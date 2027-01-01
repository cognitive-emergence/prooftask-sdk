import type { ProofTaskClient } from './client.ts';
import type { FulfillmentIndex, FulfillmentExport } from './generated/types.ts';
import { verifyRecordOffline, type OfflineVerificationInput } from './verify.ts';

type Reader = Pick<ProofTaskClient, 'exportFulfillment'>;
export type VerificationPolicy = Pick<OfflineVerificationInput, 'trust' | 'checkedAt' | 'verifierPath' | 'timeoutMs'>;
type SignedFile = Exclude<FulfillmentExport, FulfillmentIndex>;
type Citation = { projectId: string; agreementDigest: string; receiptId: string };
type Ref = FulfillmentIndex['receipts'][number];
const digest = /^[a-f0-9]{64}$/;

export async function readFulfillmentIndex(reader: Reader, projectId: string): Promise<FulfillmentIndex> {
  const index = await reader.exportFulfillment({ id: projectId, body: { view: 'INDEX' } });
  if (!('receipts' in index) || !Array.isArray(index.receipts)) throw new Error('FULFILLMENT_INDEX_REQUIRED');
  return index;
}

function only(index: FulfillmentIndex, id: string): Ref {
  const matches = index.receipts.filter(r => r.id === id);
  if (!digest.test(id) || matches.length !== 1) throw new Error('RECEIPT_REFERENCE_MISMATCH');
  return matches[0]!;
}

/** The caller pins the issuer independently of the returned data. Never trust an ID or a
 * standing from an unverified file. Take an immutable JSON snapshot before awaiting the verifier. */
export async function verifyStageEvidence(file: SignedFile, expected: Omit<Citation,'projectId'>, policy: VerificationPolicy = {}) {
  const { receiptId, agreementDigest } = expected;
  const snapshot: SignedFile = JSON.parse(JSON.stringify(file));
  const verification = await verifyRecordOffline({ ...policy, record: snapshot });
  if (verification.exitCode !== 0 || verification.outcome !== 'VERIFIED_WITH_LIMITATIONS') throw new Error('STAGE_SIGNATURE_NOT_VERIFIED');
  const { schema, data } = snapshot.body;
  const version = 'prooftask.fulfillment-manifest/v1';
  const receipts = schema === version ?
    (data.versions as { receipts: SignedFile[] }[]).flatMap(v => v.receipts.map(r => r.body.data.receipt)) :
    schema === 'prooftask.stage-receipt/v1' ? [data.receipt] : [];
  const found = (receipts as (Ref & {agreementDigest: string})[]).filter(r => r.id === receiptId && r.agreementDigest === agreementDigest);
  if (!digest.test(receiptId) || !digest.test(agreementDigest) || found.length !== 1) throw new Error('RECEIPT_REFERENCE_MISMATCH');
  return { file: snapshot, decision: found[0]!, verification: 'VERIFIED_WITH_LIMITATIONS' as const, currentStatus: 'UNKNOWN' as const };
}

/** Fetch by an explicit reference, binding both heads. A 409 must lead to a new selection.
 * A manifest can have gaps. Matching one receipt does not mean the project was accepted. */
export async function exportStageEvidence(reader: Reader, citation: Citation, view: 'RECEIPT' | 'MANIFEST',
  policy: VerificationPolicy = {}, index?: FulfillmentIndex) {
  const target = { ...citation };
  const source = index ?? await readFulfillmentIndex(reader, target.projectId);
  const ref = only(source, target.receiptId);
  const heads = { expectedEventHash: source.expectedEventHash, expectedStatementHash: source.expectedStatementHash };
  const file = await reader.exportFulfillment({ id: target.projectId, body: view === 'MANIFEST'
    ? { view, ...heads } : { view, receiptId: target.receiptId, ...heads } });
  if (!('body' in file) || file.body.schema !== (view === 'MANIFEST' ? 'prooftask.fulfillment-manifest/v1' : 'prooftask.stage-receipt/v1'))
    throw new Error('STAGE_FILE_REQUIRED');
  const checked = await verifyStageEvidence(file, target, policy);
  if (ref.kind !== checked.decision.kind || ref.obligation !== checked.decision.obligation || ref.standing !== checked.decision.standing)
    throw new Error('DECISION_CHANGED_REFRESH_REQUIRED');
  return checked;
}

/** Preflight a specific previously reviewed permission before returning to the person
 * or system that controls execution. No inference of permitted actions from free text. */
export async function checkStagePermission(reader: Reader, expected: Citation & {
  statementId: string; stageReference: string | null; files: Ref['files'];
}, policy: VerificationPolicy = {}) {
  const target = structuredClone(expected);
  const index = await readFulfillmentIndex(reader, target.projectId);
  const match = (ref: Ref) => {
    const keys = (files: Ref['files']) => files.map(f => f.criterionId + ':' + f.sha256).sort();
    const now = policy.checkedAt ? Date.parse(policy.checkedAt) : Date.now();
    return ref.kind === 'GO_AHEAD' && ref.standing === 'IN_EFFECT' && ref.obligation === target.stageReference &&
      !!target.statementId && ref.statementId === target.statementId && (!ref.until || Date.parse(ref.until) > now)
      && target.files.length > 0 && target.files.every(f => /^c[1-9][0-9]*$/.test(f.criterionId) && digest.test(f.sha256))
      && JSON.stringify(keys(ref.files)) === JSON.stringify(keys(target.files));
  };
  if (!match(only(index, target.receiptId))) throw new Error('REVIEW_PERMISSION_REQUIRED');
  const checked = await exportStageEvidence(reader, target, 'RECEIPT', policy, index);
  const current = await readFulfillmentIndex(reader, target.projectId);
  if (index.expectedEventHash !== current.expectedEventHash || index.expectedStatementHash !== current.expectedStatementHash ||
      current.outcome === 'TERMINATED' || current.outcome === 'REJECTED' || !match(checked.decision) || !match(only(current,target.receiptId)))
    throw new Error('REVIEW_PERMISSION_REQUIRED');
  return { receiptId: target.receiptId, observedAt: current.asOf, status: 'FILES_MATCH_CURRENT_STATEMENT' as const,
    requiresScopeConfirmation: true as const, executionAuthorized: false as const };
}
