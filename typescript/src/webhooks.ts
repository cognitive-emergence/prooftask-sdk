/** Webhook signature verification, as docs/developers/PROJECT_EVENTS.md specifies:
 * - `prooftask-signature` is `v1=` followed by the lowercase hex HMAC-SHA256 of `timestamp + "." + raw body`, keyed by the subscription secret;
 * - `prooftask-timestamp` is the attempt time in Unix seconds; reject it when more than five minutes away from now;
 * - compare in constant time, and verify the exact raw bytes before parsing JSON.
 * A valid signature proves the request came from ProofTask for this subscription. It is not current project authority:
 * read the current project state before acting, and deduplicate by `prooftask-event-id` (retries repeat events). */
import { createHmac, timingSafeEqual } from 'node:crypto';
import { WebhookVerificationError } from './errors.ts';

export const SIGNATURE_HEADER = 'prooftask-signature';
/** Sent only during a rotate-secret grace period: the same signature with the new secret (prooftask-signature keeps the earlier one). */
export const NEXT_SIGNATURE_HEADER = 'prooftask-signature-next';
export const TIMESTAMP_HEADER = 'prooftask-timestamp';
export const EVENT_ID_HEADER = 'prooftask-event-id';
export const DELIVERY_ID_HEADER = 'prooftask-delivery-id';
/** Five minutes, the documented freshness window. */
export const DEFAULT_TOLERANCE_SECONDS = 300;

type Bytes = string | Uint8Array;
const bytes = (value: Bytes) => typeof value === 'string' ? Buffer.from(value, 'utf8') : Buffer.from(value.buffer, value.byteOffset, value.byteLength);

/** The `v1=` signature ProofTask sends for these bytes. Useful to test a receiver. */
export function signWebhookPayload(secret: string, timestamp: string, rawBody: Bytes): string {
  return 'v1=' + createHmac('sha256', secret).update(Buffer.concat([Buffer.from(timestamp + '.', 'utf8'), bytes(rawBody)])).digest('hex');
}

export interface VerifyWebhookInput {
  /** The subscription's signing secret, returned once on create or rotate-secret. During a rotation, pass both secrets. */
  secret: string | readonly string[];
  /** The exact request body bytes, before any JSON parsing or re-encoding. */
  rawBody: Bytes;
  /** The `prooftask-timestamp` header. */
  timestamp: string | null | undefined;
  /** The `prooftask-signature` header. */
  signature: string | null | undefined;
  /** The `prooftask-signature-next` header, present only during a rotate-secret grace period. */
  signatureNext?: string | null | undefined;
  /** Current time in milliseconds (default Date.now()). */
  now?: number;
  /** Freshness window in seconds (default 300). */
  toleranceSeconds?: number;
}

/** Throws WebhookVerificationError unless the signature and timestamp are valid. */
export function verifyWebhookSignature(input: VerifyWebhookInput): void {
  const { rawBody, timestamp, signature } = input, secrets = typeof input.secret === 'string' ? [input.secret] : [...(input.secret ?? [])];
  if (!secrets.length || secrets.some(s => typeof s !== 'string' || !s)) throw new TypeError('secret is required');
  if (typeof timestamp !== 'string' || !timestamp) throw new WebhookVerificationError('MISSING_HEADER', 'Missing prooftask-timestamp header');
  if (typeof signature !== 'string' || !signature) throw new WebhookVerificationError('MISSING_HEADER', 'Missing prooftask-signature header');
  if (!/^\d{1,12}$/.test(timestamp)) throw new WebhookVerificationError('TIMESTAMP_INVALID', 'prooftask-timestamp must be Unix seconds');
  const tolerance = input.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS, now = input.now ?? Date.now();
  if (Math.abs(now - Number(timestamp) * 1000) > tolerance * 1000) throw new WebhookVerificationError('TIMESTAMP_OUT_OF_TOLERANCE', 'prooftask-timestamp is more than ' + tolerance + ' seconds from now');
  if (!/^v1=[a-f0-9]{64}$/.test(signature)) throw new WebhookVerificationError('SIGNATURE_FORMAT_INVALID', 'prooftask-signature must be v1= followed by 64 lowercase hex characters');
  // Either header may match either secret: the receiver can switch to the new secret at any time during the grace period.
  const given = [signature, ...(typeof input.signatureNext === 'string' && /^v1=[a-f0-9]{64}$/.test(input.signatureNext) ? [input.signatureNext] : [])].map(s => Buffer.from(s.slice(3), 'hex'));
  const matches = secrets.some(secret => { const expected = Buffer.from(signWebhookPayload(secret, timestamp, rawBody).slice(3), 'hex'); return given.some(g => timingSafeEqual(expected, g)); });
  if (!matches) throw new WebhookVerificationError('SIGNATURE_MISMATCH', 'Signature does not match this secret and body');
}

/** Header lookup over a Fetch `Headers`, a Node `IncomingHttpHeaders` or a plain object, case-insensitively. */
export type HeaderSource = Headers | Record<string, string | string[] | undefined>;
function header(headers: HeaderSource, name: string): string | undefined {
  if (typeof (headers as Headers).get === 'function') return (headers as Headers).get(name) ?? undefined;
  for (const [key, value] of Object.entries(headers as Record<string, string | string[] | undefined>))
    if (key.toLowerCase() === name) return Array.isArray(value) ? (value.length === 1 ? value[0] : undefined) : value;
  return undefined;
}

export interface VerifiedWebhook<E = Record<string, unknown>> {
  /** Stable event ID: deduplicate side effects with it. For a test request it is the `whtest_…` ID. */
  eventId: string;
  deliveryId: string;
  /** Attempt time in Unix seconds. */
  timestamp: number;
  /** True for a `POST /webhooks/{id}/test` request: acknowledge it and do not act on it. */
  isTest: boolean;
  /** The parsed body. */
  event: E;
}

/** Verifies a received request and returns its parsed body and identifiers. Throws WebhookVerificationError otherwise. */
export function constructWebhookEvent<E = Record<string, unknown>>(input: { secret: string | readonly string[]; rawBody: Bytes; headers: HeaderSource; now?: number; toleranceSeconds?: number }): VerifiedWebhook<E> {
  const timestamp = header(input.headers, TIMESTAMP_HEADER), signature = header(input.headers, SIGNATURE_HEADER), signatureNext = header(input.headers, NEXT_SIGNATURE_HEADER);
  verifyWebhookSignature({ secret: input.secret, rawBody: input.rawBody, timestamp, signature, signatureNext,
    ...(input.now !== undefined ? { now: input.now } : {}), ...(input.toleranceSeconds !== undefined ? { toleranceSeconds: input.toleranceSeconds } : {}) });
  const eventId = header(input.headers, EVENT_ID_HEADER), deliveryId = header(input.headers, DELIVERY_ID_HEADER);
  if (!eventId || !deliveryId) throw new WebhookVerificationError('MISSING_HEADER', 'Missing prooftask-event-id or prooftask-delivery-id header');
  let event: E;
  try { event = JSON.parse(bytes(input.rawBody).toString('utf8')) as E; } catch { throw new WebhookVerificationError('BODY_NOT_JSON', 'Body is not JSON'); }
  const type = (event as { type?: unknown } | null)?.type;
  return { eventId, deliveryId, timestamp: Number(timestamp), isTest: type === 'webhook.test', event };
}

/** One row of `listPendingWebhookEvents` (pull mode): the body and signature a push attempt would carry. */
export interface PulledWebhookEvent { deliveryId: string; eventId: string; timestamp: string; signature: string; signatureNext?: string; payload: string }

/** Verifies one pulled row exactly as a pushed request (same secret, signature and five-minute freshness) and returns its
 * identifiers and parsed body. Throws WebhookVerificationError otherwise. Pull mode lets a local development machine read
 * events without a public HTTPS endpoint: `GET /webhooks/{id}/pending`, verify, process, then `POST /webhooks/{id}/pending/ack`. */
export function constructPulledWebhookEvent<E = Record<string, unknown>>(input: { secret: string | readonly string[]; item: PulledWebhookEvent; now?: number; toleranceSeconds?: number }): VerifiedWebhook<E> {
  const { item } = input;
  return constructWebhookEvent<E>({ secret: input.secret, rawBody: item.payload, now: input.now, toleranceSeconds: input.toleranceSeconds,
    headers: { [TIMESTAMP_HEADER]: item.timestamp, [SIGNATURE_HEADER]: item.signature, ...(item.signatureNext ? { [NEXT_SIGNATURE_HEADER]: item.signatureNext } : {}), [EVENT_ID_HEADER]: item.eventId, [DELIVERY_ID_HEADER]: item.deliveryId } });
}

/** The two operations pull mode needs, as `ProofTaskClient` provides them. */
export interface PullClient {
  listPendingWebhookEvents(args: { subscriptionId: string; after?: string }): Promise<{ rows: PulledWebhookEvent[]; next: string | null }>;
  acknowledgeWebhookEvents(args: { subscriptionId: string; body: { deliveryIds: string[] } }): Promise<unknown>;
}

/** One pull pass: reads every pending page, verifies each row, calls `handle` and acknowledges the rows it handled, page by
 * page. A row that fails verification is not handled and not acknowledged (it stays pending); `handle` throwing stops the
 * pass after acknowledging the rows already handled. Returns how many rows were handled. Deduplicate by eventId in
 * `handle`: an acknowledgement lost in transit means the row is returned again. */
export async function pullWebhookEvents<E = Record<string, unknown>>(client: PullClient, input: { subscriptionId: string; secret: string;
  handle: (event: VerifiedWebhook<E>) => Promise<void> | void; now?: () => number }): Promise<{ handled: number; rejected: number }> {
  let handled = 0, rejected = 0, after: string | undefined;
  for (let pages = 0; pages < 1000; pages++) {
    const page = await client.listPendingWebhookEvents({ subscriptionId: input.subscriptionId, ...(after ? { after } : {}) });
    const done: string[] = [];
    try {
      for (const item of page.rows) {
        let event: VerifiedWebhook<E>;
        try { event = constructPulledWebhookEvent<E>({ secret: input.secret, item, ...(input.now ? { now: input.now() } : {}) }); }
        catch (error) { if (error instanceof WebhookVerificationError) { rejected++; continue; } throw error; }
        await input.handle(event); done.push(item.deliveryId); handled++;
      }
    } finally {
      if (done.length) await client.acknowledgeWebhookEvents({ subscriptionId: input.subscriptionId, body: { deliveryIds: done } });
    }
    if (page.next === null || page.next === undefined) break;
    after = page.next;
  }
  return { handled, rejected };
}
