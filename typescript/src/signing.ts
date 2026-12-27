/** Signing with the agent's own key (docs/developers/AGENT_WORKFLOWS.md, "Sign with the agent's own key"). When a grant names
 * the agent's key, an act that enters the record needs its signature: ProofTask first answers with the statement it would
 * record, and the same request is sent again with a signature over it. The client does both steps and never signs a statement
 * that says something else than the request. */
import { createHash, createPrivateKey, createPublicKey, sign, type KeyObject } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { ProofTaskError } from './errors.ts';

export interface AgentSigner {
  /** Signs these exact bytes with the agent's Ed25519 key and returns the 64-byte signature. */
  sign(canonical: Uint8Array): Uint8Array | Promise<Uint8Array>;
  /** Your own check before signing, for example that `specificationDigest` is the agreement you read. Throw to refuse. */
  review?(statement: Record<string, unknown>, request: unknown): void | Promise<void>;
}
/** What the server answers to a rehearsal (`prooftask.agent-signature-request/v1`). */
export interface AgentStatement { schema: string; recorded: false; statement: Record<string, unknown>; canonical: string; digest: string }
/** The statement does not say what the request says. Nothing was signed and nothing was recorded. */
export class StatementMismatchError extends ProofTaskError {
  readonly member: string;
  constructor(member: string) { super('The statement to sign does not match the request: ' + member); this.member = member; }
}

type Json = Record<string, unknown>;
const object = (v: unknown): v is Json => !!v && typeof v === 'object' && !Array.isArray(v);
const text = (v: unknown) => typeof v === 'string' ? v.trim() : '';
const ACT_STATEMENT = 'https://humanjudgment.org/ns/conformity-act-statement/1.0', BATCH_ACT = 'prooftask.outcome-batch-act/v1';

/** Throws StatementMismatchError unless the statement is well formed and says the same act, decision and reasons as the request. */
export function checkAgentStatement(asked: unknown, body: unknown, projectId?: string): asserts asked is AgentStatement {
  const expect = (ok: boolean, member: string) => { if (!ok) throw new StatementMismatchError(member); };
  expect(object(asked) && asked.schema === 'prooftask.agent-signature-request/v1' && asked.recorded === false && object(asked.statement) && typeof asked.canonical === 'string', 'schema');
  const { statement: s, canonical, digest } = asked as unknown as AgentStatement, request = object(body) ? body : {}, input = object(request.input) ? request.input : request;
  let parsed: unknown; try { parsed = JSON.parse(canonical); } catch { /* reported below */ }
  expect(isDeepStrictEqual(parsed, s), 'canonical');
  expect(digest === 'sha256:' + createHash('sha256').update(canonical, 'utf8').digest('hex'), 'digest');
  if (s.schema === BATCH_ACT) { expect(s.act === 'CONFIRM_COUNT' && input.action === 'confirm', 'act'); expect(projectId === undefined || s.taskId === projectId, 'taskId'); return; }
  expect(s.schema === ACT_STATEMENT && s.actorKind === 'AGENT', 'schema');
  const decides = typeof input.submissionId === 'string', delivers = !decides && Array.isArray(input.items);
  expect(s.act === (decides ? 'DECISION' : delivers ? 'DELIVERY' : 'AGREEMENT'), 'act');
  if (!decides) { expect(s.decision === null, 'decision'); return; }
  const d = object(s.decision) ? s.decision : {}, criteria = Array.isArray(d.criteria) ? d.criteria as Json[] : [], given = Array.isArray(input.criteria) ? input.criteria as Json[] : [];
  expect(s.deliveryId === 'urn:uuid:' + String(input.submissionId), 'deliveryId');
  expect(d.action === input.action, 'decision.action'); expect(text(d.note) === text(input.reason), 'decision.note');
  expect(criteria.length === given.length && given.every(g => criteria.some(c => c.criterionId === g.criterionId && c.verdict === g.verdict && text(c.note) === text(g.note))), 'decision.criteria');
}

/** A signer from an Ed25519 private key (PEM or KeyObject), with the `publicKey` to send in `startAgentConnection`. */
export function ed25519Signer(key: string | KeyObject, review?: AgentSigner['review']): AgentSigner & { publicKey: string } {
  const privateKey = typeof key === 'string' ? createPrivateKey(key) : key;
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new TypeError('the agent key must be an Ed25519 private key');
  return { publicKey: createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).toString('base64url'), sign: canonical => sign(null, canonical, privateKey), ...(review ? { review } : {}) };
}
/** Checks the statement and returns the request to send, with its signature. */
export async function signRequest(signer: AgentSigner, asked: unknown, body: Json, projectId?: string): Promise<Json> {
  checkAgentStatement(asked, body, projectId);
  await signer.review?.(asked.statement, body);
  return { ...body, signature: Buffer.from(await signer.sign(Buffer.from(asked.canonical, 'utf8'))).toString('base64url') };
}
