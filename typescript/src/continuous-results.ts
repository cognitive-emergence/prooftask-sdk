/** Continuous results: send one party's records of a continuous cooperation, read its batches and signed results, and
 * check a signed result offline (https://prooftask.com/developers/continuous-results.md).
 * These three endpoints are not Agent API operations. They take a record key (`ptx_…`) that a signed-in person of one
 * party creates on the cooperation page, so they have their own small client and never receive an Agent credential.
 * Hand-written from https://prooftask.com/developers/continuous-results-openapi.json. */
import { createHash, createPublicKey, verify } from 'node:crypto';
import { SDK_VERSION, checkedOrigin, exchange } from './client.ts';
import type { RequestOptions } from './core.ts';

/** A time: a timestamp with a time zone (`2026-10-01T10:00:00Z`), or Unix seconds or milliseconds. */
export type RecordTime = string | number;

/** One record. A person can map other field paths once on the cooperation page; then send the event as your system has it. */
export interface ContinuousRecord {
  /** The identifier both parties use for the same result: 1 to 200 characters, or a whole number. */
  item?: string | number;
  /** When the result happened. Required the first time this party sends the identifier. */
  at?: RecordTime;
  /** Buyer records: when it was reopened. Empty or null means it was not. */
  reopenedAt?: RecordTime | null;
  /** Buyer records: true when a person took over. */
  handedOff?: boolean | string | null;
  /** Buyer records, optional: when your own record last changed. An older event than the one kept changes nothing. */
  updatedAt?: RecordTime;
  /** Buyer records: each fact the two parties agreed, named by its identifier. True or false for a yes-or-no fact; a time, or empty or null when it did not happen. */
  [member: string]: unknown;
}

/** Why one record of an accepted request was refused (`errors[].reason`). The other records of the request are kept. */
export const RECORD_ERROR_REASONS = ['EXECUTION_RECORD_INVALID', 'EXECUTION_RECORD_ID_INVALID', 'EXECUTION_RECORD_TIME_INVALID', 'EXECUTION_RECORD_REOPENED_INVALID',
  'EXECUTION_RECORD_HANDOFF_INVALID', 'EXECUTION_RECORD_FACT_INVALID', 'EXECUTION_RECORD_KIND_INVALID', 'EXECUTION_RECORD_QUANTITY_INVALID',
  'EXECUTION_RECORD_VALUE_CHANGED', 'EXECUTION_RECORD_UPDATED_INVALID', 'EXECUTION_RECORD_TIME_REQUIRED', 'EXECUTION_RECORD_IN_FUTURE', 'EXECUTION_RECORD_OUTSIDE_TERM',
  'EXECUTION_RECORD_AFTER_FINAL', 'EXECUTION_RECORD_TIME_CHANGED', 'EXECUTION_BATCH_FULL'] as const;
export type RecordErrorReason = typeof RECORD_ERROR_REASONS[number];
export interface RecordError {
  /** Position of the record in the request, from 0. */
  index: number;
  reason: RecordErrorReason;
  /** The identifier, present when the record could be read and was refused afterwards. */
  item?: string;
}
/** The answer to an accepted request. Read `rejected` and `errors`: some records may have been refused. */
export interface SendRecordsResult {
  /** Records that added or changed something. */
  accepted: number;
  /** Records that repeated what was already kept. */
  unchanged: number;
  /** Records refused. May be more than the errors listed. */
  rejected: number;
  /** The first 100 refused records. */
  errors: RecordError[];
}
export interface SendRecordsOptions {
  /** You have sent every record up to this time. Not later than now. A batch is judged only when both parties are complete. */
  completeThrough?: RecordTime;
}

export interface BatchCounts { eligible: number; excluded: number; pending: number; review: number; buyerOnly: number }
export const BATCH_STATES = ['COLLECTING', 'OBSERVING', 'WAITING_DATA', 'PAUSED', 'EMPTY', 'TO_CONFIRM', 'CONFIRMED_OPEN', 'CONFIRMED'] as const;
export type BatchState = typeof BATCH_STATES[number];
/** What a batch waits for. PROVIDER is the supplier. */
export const BATCH_HOLDS = ['WAITING_BUYER_DATA', 'WAITING_PROVIDER_DATA', 'WAITING_BOTH_DATA', 'NOT_ENABLED', 'CAP_REACHED', 'QUOTE_REQUIRED', 'UNAVAILABLE', 'NO_AUTHORIZATION', 'OVER_LIMIT'] as const;
export type BatchHold = typeof BATCH_HOLDS[number];
export interface Batch {
  /** The UTC date the period starts, for example `2026-10-01`. */
  id: string;
  start: string; end: string;
  state: BatchState;
  hold: BatchHold | null;
  /** False while counts and amount are a preview of the records received so far. */
  judged: boolean;
  counts: BatchCounts;
  /** Decimal string in the agreed currency, worked out from the agreed prices. Not a payment. */
  amount: string;
  windowClosesAt: string;
  judgedFrom: string;
  /** Latest signed version; 0 when none. */
  version: number;
  /** The latest signed version, or null. Under rules of version 2: the latest signed count once its confirmation is signed;
   * null while that count is not confirmed, even though it is signed. */
  confirmed: SignedVersion | null;
  /** Rules of version 2 only: the parties whose records were not complete when the batch was counted. */
  notReceived?: ('BUYER' | 'PROVIDER')[];
  /** Rules of version 2 only: the latest signed count, confirmed or not; null when none. A count is signed when the batch
   * is due and never waits for a confirmation, so a count here does not mean the buyer agreed: read `confirmed`. */
  counted?: SignedVersion | null;
}
/** One signed version of a batch, as a batch lists it. */
export interface SignedVersion {
  version: number;
  /** SHA-256 of the signature text. */
  digest: string;
  at: string; amount: string; counts: BatchCounts;
  /** How it was confirmed. Absent on a count of rules of version 2 that is not confirmed. */
  method?: 'AUTOMATIC' | 'BUYER' | 'AGENT';
  /** Name of the buyer's agent, when `method` is AGENT. */
  agent?: string;
  /** Rules of version 2 only, once this count is confirmed: the digest and time of the separate signed confirmation. */
  confirmed?: { digest: string; at: string };
  itemsSha256: string;
}
export interface BatchList {
  taskId: string;
  /** The party this key belongs to. PROVIDER is the supplier. */
  side: 'BUYER' | 'PROVIDER';
  now: string;
  /** Up to 60 batches, newest first. */
  batches: Batch[];
}

export const RESULT_TYPE = 'prooftask-outcome-batch+jwt';
/** The JWS type of a separate signed confirmation (rules of version 2). */
export const CONFIRMATION_TYPE = 'prooftask-outcome-batch-confirmation+jwt';
/** How a count was confirmed: by the buyer, within a limit the buyer authorized in advance, or (rules of version 2) by an
 * agent of the buyer; `authorization` names the permission a person of the buyer gave it. */
export type ConfirmationMethod = { method: 'BUYER' } | { method: 'AGENT'; agent: { id: string; name: string; authorization: string } } | { method: 'AUTOMATIC'; authorizationId: string; limit: string; authorizedAt: string };
interface CountedValues {
  taskId: string; agreementDigest: string; termsSha256: string;
  batch: { id: string; start: string; end: string };
  version: number; previousVersion: string | null; previousBatch: string | null;
  counts: BatchCounts; currency: string;
  amount: string; itemsSha256: string; issuedAt: string;
  /** Always false: the file states a count, it does not order a payment. */
  paymentAuthorized: false;
  statement: string;
}
/** Rules of version 1: one signed object states the count and the confirmation it was issued under. */
export interface BatchResult extends CountedValues { schema: 'prooftask.outcome-batch/v1'; unitPrice: string; confirmation: ConfirmationMethod; judgedAt: string }
/** Rules of version 2: the signed count alone, issued when the batch is counted. It has no `confirmation` member and says
 * nothing about the buyer: whether the buyer confirmed it is the separate signed statement `BatchConfirmation`. */
export interface BatchCount extends CountedValues {
  schema: 'prooftask.outcome-batch/v2' | 'prooftask.outcome-batch/v3'; countedAt: string; timeZone: string;
  /** Version 3 only, from here to `correction`: who issued the count, for whom and under which agreement. The names are the ones the agreement states. */
  id?: string; issuer?: string; purpose?: 'BUSINESS' | 'TEST' | 'DEMO'; agreementVersion?: number;
  parties?: { buyer: { id: string; name: string }; supplier: { id: string; name: string } };
  /** The end of the agreed period to question a line this version set or changed. */
  questionsUntil?: string;
  /** The last moment at which a record received can change the count of this batch. */
  recordsUntil?: string;
  /** What this version changed; null on the first version. */
  correction?: { changedItems: number; previousAmount: string; previousCounts: BatchCounts } | null;
  /** One entry per agreed price. `quantity` is present when prices are for a quantity; `priceSteps` when the price has steps. */
  lines: { kind: string; label: string; unitPrice: string; priceSteps?: { through: number | null; unitPrice: string }[]; counted: number; quantity?: string; amount: string }[];
  /** Agreed fixed amounts of a batch. `applied` differs from `agreed` when the batch was cut short: it is the share of its days. */
  fixedFee?: { agreed: string; applied: string }; minimum?: { agreed: string; applied: string }; maximum?: { agreed: string; applied: string };
  days: { counted: number; full: number };
  /** The parties that had not sent all their records when the batch was counted. */
  notReceived: ('BUYER' | 'SUPPLIER')[];
}
/** Rules of version 2: the buyer's confirmation of one signed count, or the prior authorization that applied.
 * `count` is the SHA-256 of that count's signature text, so the statement confirms that count and no other version. */
export interface BatchConfirmation {
  /** v3 confirms a count of version 3 and names the buyer in `by`. Earlier counts: v1, or v2 when an agent confirmed. */
  schema: 'prooftask.outcome-batch-confirmation/v1' | 'prooftask.outcome-batch-confirmation/v2' | 'prooftask.outcome-batch-confirmation/v3';
  /** v3 only: the buyer, and a reference to the person the act is recorded under (not an email address). */
  by?: { role: 'BUYER'; organization: { id: string; name: string }; person: string }; issuer?: string; taskId: string; agreementDigest: string;
  batch: { id: string; start: string; end: string };
  version: number; count: string; amount: string; currency: string;
  confirmation: ConfirmationMethod; confirmedAt: string;
  /** The agent's own Ed25519 signature over this act; `grant` is the digest of the permission a person's device signed. */
  agentSignature?: { algorithm: 'EdDSA'; publicKey: string; grant: string; signature: string };
  /** Always false: a confirmation is not a payment and does not order one. */
  paymentAuthorized: false;
  statement: string;
}
/** What the service knew about the batch when it wrote the file. Not signed and not part of the result: it tells the
 * reader of an earlier version that a later one exists, or that an item was questioned since. True only at `asOf`. */
export interface ResultFileStatus {
  /** Always false: this member is not covered by the signature. */
  signed: false;
  asOf: string;
  /** The latest signed version of this batch at `asOf`. */
  latestVersion: number;
  /** Whether this file is that latest version. */
  isLatest: boolean;
  /** Items of this batch that were open at `asOf`: still observed, or questioned and not decided. */
  openItems: number;
  /** Rules of version 2 only: whether a signed confirmation of this version existed at `asOf`. Not signed: check the
   * `confirmation` member itself with `verifyConfirmation`. */
  confirmed?: boolean;
}
/** Independent time for the signatures of the file. Not signed: an authority stamps the SHA-256 of each signature text after
 * signing, so a stamp may be missing at first. Neither `verifyResult` nor `verifyConfirmation` reads it. */
export interface ResultFileTimestamps {
  items: {
    /** Which signature was stamped: `signature` of the file, or `confirmation.signature`. */
    of: 'COUNT' | 'CONFIRMATION';
    type: 'rfc3161';
    /** SHA-256 of that signature text, in hex: the value inside the token. */
    sha256: string;
    /** The RFC 3161 token, DER in base64. */
    token: string;
    assurance?: 'BEST_EFFORT' | 'CONTRACTED';
    /** Later tokens, oldest first. Each stamps the SHA-256 of the token before it. */
    renewals?: string[];
  }[];
  /** Certificates and revocation lists for the tokens, as PEM. */
  validationPem: string;
}
/** The signed result file of one batch. Both parties receive the same `result`, `items` and `signature`. */
export interface ResultFile {
  /** `prooftask.outcome-batch/v1` under rules of version 1; the signed count `prooftask.outcome-batch/v2` or `/v3` under rules of version 2. */
  result: BatchResult | BatchCount;
  /** The item list as CSV: item, at, result, reason, then one column for each agreed fact. Its SHA-256 is `result.itemsSha256`. */
  items: string;
  /** Compact JWS over the canonical JSON of `result` (EdDSA). */
  signature: string;
  /** Not signed. `verifyResult` checks `result`, `items` and `signature` without it. */
  status: ResultFileStatus;
  /** Present once an authority has stamped a signature of this file. */
  timestamps?: ResultFileTimestamps;
  /** Rules of version 2 only, and only once this count is confirmed: the separate statement and its own signature (compact
   * JWS over the canonical JSON of `statement`). A file without it is a valid signed count that nobody has confirmed;
   * it never means the buyer agreed. Check it with `verifyConfirmation`. */
  confirmation?: { statement: BatchConfirmation; signature: string;
    /** The permission a person's device signed for the agent's key, when an agent with its own key confirmed. */
    agentGrant?: Record<string, unknown> };
}
export interface GetResultOptions {
  /** An earlier version. Omit for the latest. */
  version?: number;
}

export interface ContinuousResultsOptions {
  /** The record key (`ptx_…`), shown once when a person creates it. It reads batches and results only when that person allowed reading. */
  key: string;
  /** Service origin. Defaults to https://prooftask.com. Plain http is accepted only for a loopback test server. */
  origin?: string;
  /** Request timeout in milliseconds (default 30000). */
  timeoutMs?: number;
  /** Retries after a network failure, a timeout, 429 or 503 (default 2). */
  maxRetries?: number;
  /** Replaces the global fetch, for example to add a proxy. */
  fetch?: typeof fetch;
  /** Appended to the user-agent header. */
  userAgent?: string;
}

const INTAKE = '/api/acceptance/executions/intake';

export class ContinuousResultsClient {
  readonly origin: string;
  readonly #key: string;
  readonly #timeoutMs: number;
  readonly #maxRetries: number;
  readonly #fetch: typeof fetch;
  readonly #userAgent: string;

  constructor(options: ContinuousResultsOptions) {
    if (typeof options?.key !== 'string' || !/^ptx_[A-Za-z0-9_-]{43}$/.test(options.key)) throw new TypeError('key must be a record key: ptx_ followed by 43 characters');
    this.origin = checkedOrigin(options.origin ?? 'https://prooftask.com');
    this.#key = options.key;
    this.#timeoutMs = options.timeoutMs ?? 30000;
    this.#maxRetries = options.maxRetries ?? 2;
    this.#fetch = options.fetch ?? globalThis.fetch;
    this.#userAgent = `prooftask-sdk-typescript/${SDK_VERSION}${options.userAgent ? ' ' + options.userAgent : ''}`;
  }

  #call<T>(operationId: string, method: 'GET' | 'POST', path: string, body: unknown, options: RequestOptions = {}): Promise<T> {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const headers: Record<string, string> = { accept: 'application/json', 'user-agent': this.#userAgent, authorization: 'Bearer ' + this.#key };
    if (payload !== undefined) headers['content-type'] = 'application/json';
    return exchange<T>({ fetch: this.#fetch, operationId, method, url: this.origin + path, headers, payload, write: method !== 'GET',
      retries: options.maxRetries ?? this.#maxRetries, timeoutMs: options.timeoutMs ?? this.#timeoutMs, signal: options.signal });
  }

  /** Sends this party's records, at most 2,000 in one request. A refused record does not refuse the others: the answer
   * lists it under `errors`. Sending the same record again changes nothing and is not charged again, so this call is
   * retried, and after an uncertain result you send the same records again. With an empty list and `completeThrough`
   * you state that you are complete without sending anything new. */
  sendRecords(records: readonly ContinuousRecord[], send: SendRecordsOptions = {}, options?: RequestOptions): Promise<SendRecordsResult> {
    if (!Array.isArray(records)) throw new TypeError('sendRecords: records must be a list');
    return this.#call('sendRecords', 'POST', INTAKE, { records, ...(send.completeThrough !== undefined ? { completeThrough: send.completeThrough } : {}) }, options);
  }

  /** Lists up to 60 batches of this key's cooperation, newest first. Needs a key that may read. */
  listBatches(options?: RequestOptions): Promise<BatchList> {
    return this.#call('listBatches', 'GET', INTAKE + '/batches', undefined, options);
  }

  /** Reads the signed result file of one batch (`batch` is its id, for example `2026-10-01`). Needs a key that may read.
   * A batch without a signed result answers 404 `EXECUTION_NOT_FOUND`: request a result only when the batch's `version` is 1 or more. */
  getResult(batch: string, read: GetResultOptions = {}, options?: RequestOptions): Promise<ResultFile> {
    if (typeof batch !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(batch)) throw new TypeError('getResult: batch is the batch id, for example 2026-10-01');
    const version = read.version;
    if (version !== undefined && !(Number.isInteger(version) && version >= 1 && version <= 999999)) throw new TypeError('getResult: version is a whole number from 1');
    return this.#call('getResult', 'GET', `${INTAKE}/batches/${batch}/result${version === undefined ? '' : '?version=' + version}`, undefined, options);
  }
}

/** RFC 8785 canonical JSON of a parsed JSON value: members sorted by UTF-16 code units, no whitespace. */
function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') { if (!Number.isFinite(value)) throw new TypeError('NON_FINITE_NUMBER'); return JSON.stringify(value); }
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  if (typeof value !== 'object') throw new TypeError('UNSUPPORTED_VALUE');
  const members = value as Record<string, unknown>;
  return '{' + Object.keys(members).sort().map(name => JSON.stringify(name) + ':' + canonicalJson(members[name])).join(',') + '}';
}

/** Checks a signed result file offline against a published key: the signature, that the readable values are exactly the
 * signed ones, and that the item list is the one the result names (`itemsSha256`). No network. `publicKeyPem` is the
 * Ed25519 key from https://prooftask.com/.well-known/prooftask-trust-bundle.json (`keys[].publicKeyPem`); keep a copy
 * you obtained yourself. True shows the file is what ProofTask signed; it states a count, never a payment. Under rules of
 * version 2 (`result.schema` is `prooftask.outcome-batch/v2` or `/v3`) the count is signed before anyone confirms it: true does not
 * mean the buyer agreed. Use `verifyConfirmation` for that. */
export function verifyResult(file: unknown, publicKeyPem: string): boolean {
  try {
    const { result, items, signature } = file as ResultFile, [header, payload, value, ...rest] = signature.split('.');
    const head = JSON.parse(Buffer.from(header!, 'base64url').toString()) as { alg?: unknown; typ?: unknown };
    return rest.length === 0 && head.alg === 'EdDSA' && head.typ === RESULT_TYPE && Buffer.from(payload!, 'base64url').toString() === canonicalJson(result)
      && createHash('sha256').update(items).digest('hex') === result.itemsSha256
      && verify(null, Buffer.from(header + '.' + payload), createPublicKey(publicKeyPem), Buffer.from(value!, 'base64url'));
  } catch { return false; }
}

/** Version 1 never names an agent, version 2 always does, and version 3 names the buyer of the count it confirms. The agent's own signature, when present, must fit exactly this act. */
function wellNamed(said: BatchConfirmation, count: BatchResult | BatchCount): boolean {
  const named = count.schema === 'prooftask.outcome-batch/v3';
  if (named !== (said.schema === 'prooftask.outcome-batch-confirmation/v3')) return false;
  if (named) {
    if (said.issuer !== count.issuer || said.by?.role !== 'BUYER' || canonicalJson(said.by.organization) !== canonicalJson(count.parties!.buyer)) return false;
    if (said.confirmation.method !== 'AGENT') return said.agentSignature === undefined;
    return agentSigned(said);
  }
  if (said.schema === 'prooftask.outcome-batch-confirmation/v1') return said.confirmation.method !== 'AGENT';
  return said.schema === 'prooftask.outcome-batch-confirmation/v2' && agentSigned(said);
}
function agentSigned(said: BatchConfirmation): boolean {
  if (said.confirmation.method !== 'AGENT') return false;
  const own = said.agentSignature; if (own === undefined) return true;
  const act = { schema: 'prooftask.outcome-batch-act/v1', act: 'CONFIRM_COUNT', issuer: said.issuer, taskId: said.taskId, agreementDigest: said.agreementDigest, batch: said.batch, version: said.version,
    count: said.count, amount: said.amount, currency: said.currency, agent: said.confirmation.agent.id, grant: own.grant };
  const key = createPublicKey({ key: Buffer.from(own.publicKey, 'base64url'), format: 'der', type: 'spki' });
  return Object.keys(own).sort().join() === 'algorithm,grant,publicKey,signature' && own.algorithm === 'EdDSA' && key.asymmetricKeyType === 'ed25519' && verify(null, Buffer.from(canonicalJson(act)), key, Buffer.from(own.signature, 'base64url'));
}

/** Checks the `confirmation` member of a result file offline (rules of version 2): its own signature, that the readable
 * statement is exactly the signed one, and that it names the signed count in the same file (`count` is the SHA-256 of the
 * file's `signature`; same project, batch, version, amount and currency). No network; the key is the one `verifyResult` takes.
 * False when the file has no `confirmation`: that is a valid count nobody has confirmed, not an error, and nothing in it
 * speaks for the buyer. Run `verifyResult` on the same file as well: this function does not check the count's own signature.
 * When an agent confirmed (`confirmation.method` AGENT), the agent's own signature is checked too; `agentGrant`, the permission
 * a person's device signed for that key, is not. */
export function verifyConfirmation(file: unknown, publicKeyPem: string): boolean {
  try {
    const { result, signature, confirmation } = file as ResultFile; if (!confirmation) return false;
    const said = confirmation.statement, [header, payload, value, ...rest] = confirmation.signature.split('.');
    const head = JSON.parse(Buffer.from(header!, 'base64url').toString()) as { alg?: unknown; typ?: unknown };
    return rest.length === 0 && head.alg === 'EdDSA' && head.typ === CONFIRMATION_TYPE && Buffer.from(payload!, 'base64url').toString() === canonicalJson(said)
      && wellNamed(said, result) && result.schema !== 'prooftask.outcome-batch/v1' && said.count === createHash('sha256').update(signature).digest('hex')
      && said.taskId === result.taskId && said.batch.id === result.batch.id && said.version === result.version && said.amount === result.amount && said.currency === result.currency
      && verify(null, Buffer.from(header + '.' + payload), createPublicKey(publicKeyPem), Buffer.from(value!, 'base64url'));
  } catch { return false; }
}
