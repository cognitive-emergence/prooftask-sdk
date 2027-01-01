/** The Agent API client: generated operation methods over a small hand-written transport. */
import { GeneratedOperations, OPERATIONS, API_BASE_PATH, type OperationArgs, type OperationResults } from './generated/operations.ts';
import type { OperationSpec, Page, RequestOptions } from './core.ts';
import { apiError, ProofTaskApiError, ProofTaskTransportError, type ApiErrorBody } from './errors.ts';
import { requestIdOf } from './request-id.ts';
import { paginate } from './pagination.ts';
import { signRequest, type AgentSigner } from './signing.ts';

export const SDK_VERSION = '0.1.7';
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);

export interface ClientOptions {
  /** Service origin. Defaults to https://prooftask.com. Plain http is accepted only for a loopback test server. */
  origin?: string;
  /** Agent credential (ptag_…) issued by a person in /agents. Never sent to public bootstrap operations. */
  token?: string;
  /** Request timeout in milliseconds (default 30000). */
  timeoutMs?: number;
  /** Retries after a network failure, a timeout, 429 or 503 (default 2). Writes are retried only when their body carries a requestId. */
  maxRetries?: number;
  /** Replaces the global fetch, for example to add a proxy. */
  fetch?: typeof fetch;
  /** Signs the acts that enter a record, for a credential whose grant names the agent's own key (`ed25519Signer`). The client
   * asks for the statement, checks it against the request, signs it and sends the request again. */
  signer?: AgentSigner;
  /** Appended to the user-agent header. */
  userAgent?: string;
}

export function checkedOrigin(value: string): string {
  const url = new URL(value);
  if (url.pathname !== '/' || url.search || url.hash || url.username || url.password) throw new TypeError('origin must be a bare origin such as https://prooftask.com');
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && LOOPBACK.has(url.hostname))) throw new TypeError('origin must use https (http is accepted only for a loopback test server)');
  return url.origin;
}
const sleep = (ms: number, signal?: AbortSignal) => new Promise<void>((resolve, reject) => {
  const timer = setTimeout(resolve, ms);
  signal?.addEventListener('abort', () => { clearTimeout(timer); reject(signal.reason); }, { once: true });
});

/** One request of this package: what is sent, and how often it may be sent again. */
export interface Exchange {
  fetch: typeof fetch; operationId: string; method: string; url: string; headers: Record<string, string>;
  /** The serialized body. A retry resends exactly these bytes. */
  payload: string | undefined;
  /** A write: without a usable answer its outcome is unknown. */
  write: boolean;
  retries: number; timeoutMs: number; signal: AbortSignal | undefined;
}
/** Sends one request under the retry rules every client of this package shares: a network failure or timeout is retried
 * with a growing wait; 429 and 503 wait for `retry-after` (when it is at most 60 seconds) and are then sent again. */
export async function exchange<T>(x: Exchange): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    let response: Response;
    try {
      const signals = [AbortSignal.timeout(x.timeoutMs), ...(x.signal ? [x.signal] : [])];
      response = await x.fetch(x.url, { method: x.method, headers: x.headers, ...(x.payload !== undefined ? { body: x.payload } : {}), redirect: 'error', signal: AbortSignal.any(signals) });
    } catch (error) {
      if (x.signal?.aborted) throw error;
      if (attempt < x.retries) { await sleep(500 * 2 ** attempt, x.signal); continue; }
      throw new ProofTaskTransportError(x.operationId, x.write, error);
    }
    const text = await response.text().catch(() => undefined);
    if (response.ok) {
      if (text === undefined) throw new ProofTaskTransportError(x.operationId, x.write, new Error('UNREADABLE_BODY'));
      try { return (text === '' ? undefined : JSON.parse(text)) as T; }
      catch (error) { throw new ProofTaskTransportError(x.operationId, x.write, error); }
    }
    const retryAfterHeader = response.headers.get('retry-after'), retryAfter = retryAfterHeader && /^\d{1,6}$/.test(retryAfterHeader) ? Number(retryAfterHeader) : undefined;
    let parsed: ApiErrorBody | string | undefined = text;
    try { if (text) parsed = JSON.parse(text) as ApiErrorBody; } catch { /* keep the text */ }
    const refused = typeof parsed === 'object' && parsed !== null && parsed.retryable === false;
    if (!refused && (response.status === 429 || response.status === 503) && attempt < x.retries && (retryAfter ?? 0) <= 60) {
      await sleep(retryAfter !== undefined ? retryAfter * 1000 : 500 * 2 ** attempt, x.signal); continue;
    }
    throw apiError(x.operationId, response.status, parsed, retryAfter);
  }
}

export class ProofTaskClient extends GeneratedOperations {
  readonly origin: string;
  readonly #token: string | undefined;
  readonly #timeoutMs: number;
  readonly #maxRetries: number;
  readonly #fetch: typeof fetch;
  readonly #userAgent: string;
  readonly #signer: AgentSigner | undefined;

  constructor(options: ClientOptions = {}) {
    super();
    this.origin = checkedOrigin(options.origin ?? 'https://prooftask.com');
    if (options.token !== undefined && !/^\S{1,4096}$/.test(options.token)) throw new TypeError('token must be a non-empty string without spaces');
    this.#token = options.token;
    this.#timeoutMs = options.timeoutMs ?? 30000;
    this.#maxRetries = options.maxRetries ?? 2;
    this.#signer = options.signer;
    this.#fetch = options.fetch ?? globalThis.fetch;
    this.#userAgent = `prooftask-sdk-typescript/${SDK_VERSION}${options.userAgent ? ' ' + options.userAgent : ''}`;
  }

  /** Public metadata only. Never move the authenticated API base or replace the issuer of a historical record. */
  async issuerUrls(options?: RequestOptions): Promise<{ did: string; issuerDiscovery: string }> {
    const { conformity, connection, environment } = await this.getAgentCapabilities({}, options);
    if (!connection || typeof connection !== 'object' || Array.isArray(connection)
      || conformity?.did !== '/.well-known/did.json' || conformity.issuerDiscovery !== '/.well-known/conformity-issuer.json') {
      throw new Error('INVALID_ISSUER_DISCOVERY');
    }
    let issuer = this.origin;
    if ('didUrl' in connection || 'issuerDiscoveryUrl' in connection) {
      issuer = 'https://issuer.prooftask.com';
      if (this.origin !== 'https://prooftask.com' || environment !== undefined
        || connection.didUrl !== issuer + conformity.did || connection.issuerDiscoveryUrl !== issuer + conformity.issuerDiscovery) {
        throw new Error('INVALID_ISSUER_DISCOVERY');
      }
    }
    return { did: issuer + conformity.did, issuerDiscovery: issuer + conformity.issuerDiscovery };
  }

  /** The Agent API base URL, for example https://prooftask.com/api/agents/v1. */
  get apiBaseUrl(): string { return this.origin + API_BASE_PATH; }

  /** Builds the request URL for an operation from its arguments. */
  url<K extends keyof OperationArgs>(operation: K, args: OperationArgs[K]): string {
    const spec: OperationSpec = OPERATIONS[operation], values = args as Record<string, unknown>;
    const path = spec.path.replace(/\{([^}]+)\}/g, (_, name: string) => {
      const value = values[name];
      if (typeof value !== 'string' || !value) throw new TypeError(`${spec.operationId}: path parameter ${name} is required`);
      return encodeURIComponent(value);
    });
    const url = new URL(this.origin + spec.basePath + path);
    for (const name of spec.queryParams) { const value = values[name]; if (value !== undefined && value !== null) url.searchParams.set(name, String(value)); }
    return url.toString();
  }

  protected async call<K extends keyof OperationArgs>(operation: K, args: OperationArgs[K], options: RequestOptions = {}): Promise<OperationResults[K]> {
    const { body, id } = args as { body?: Record<string, unknown>; id?: string };
    try { return await this.#send(operation, args, options); }
    catch (error) {
      if (!this.#signer || !(error instanceof ProofTaskApiError) || error.code !== 'AGENT_SIGNATURE_REQUIRED' || !body || body.signature !== undefined) throw error;
      const send = (value: Record<string, unknown>) => this.#send(operation, { ...args, body: value } as OperationArgs[K], options);
      return send(await signRequest(this.#signer, await send({ ...body, signature: 'REHEARSAL' }), body, id));
    }
  }
  async #send<K extends keyof OperationArgs>(operation: K, args: OperationArgs[K], options: RequestOptions): Promise<OperationResults[K]> {
    const spec: OperationSpec = OPERATIONS[operation], url = this.url(operation, args);
    const body = (args as { body?: unknown }).body;
    if (spec.body === 'required' && body === undefined) throw new TypeError(`${spec.operationId}: body is required`);
    // Serialize once: a retry resends exactly these bytes.
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const headers: Record<string, string> = { accept: 'application/json', 'user-agent': this.#userAgent };
    if (payload !== undefined) headers['content-type'] = 'application/json';
    if (spec.auth) {
      if (!this.#token) throw new TypeError(`${spec.operationId} needs an Agent credential: pass token to ProofTaskClient`);
      headers.authorization = 'Bearer ' + this.#token;
    }
    const replayable = spec.method === 'GET' || requestIdOf(body) !== undefined;
    const retries = replayable ? options.maxRetries ?? this.#maxRetries : 0;
    return exchange<OperationResults[K]>({ fetch: this.#fetch, operationId: spec.operationId, method: spec.method, url, headers, payload, write: spec.method !== 'GET',
      retries, timeoutMs: options.timeoutMs ?? this.#timeoutMs, signal: options.signal });
  }

  protected pages<K extends keyof OperationArgs, R>(operation: K, args: OperationArgs[K], options?: RequestOptions): AsyncGenerator<Page<R>> {
    const first = (args as { after?: string }).after;
    return paginate<R>(after => this.call(operation, { ...args, after } as OperationArgs[K], options) as Promise<unknown> as Promise<Page<R>>, first);
  }
}
