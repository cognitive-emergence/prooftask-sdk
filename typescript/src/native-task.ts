import type { ProofTaskClient } from './client.ts';
import { exportStageEvidence, readFulfillmentIndex, type VerificationPolicy } from './stage-evidence.ts';
import type { AutomationJob, AutomationJobStatus, FulfillmentIndex } from './generated/types.ts';

export interface TaskBinding {
  /** Saved in the source workspace when the user maps a job. Never derived from an incoming event. */
  workflowReference: string;
  projectId: string;
  agreementDigest: string;
  obligation: string | null;
  jobId: string;
  requestId: string;
}

export function bindPreparedJob(job: AutomationJob): TaskBinding {
  const { envelope, projectId } = job.prepared;
  const { agreementDigest, obligation, requestId } = envelope.input;
  return { workflowReference: job.workflowReference, projectId, agreementDigest,
    obligation: obligation ?? null, jobId: job.id, requestId };
}

export type NativeReader = Pick<ProofTaskClient,'getAutomationJob' | 'exportFulfillment'>;
const invalidated = new Set(['SUPERSEDED','CANCELLED','TERMINATED','CONFIRMATION_WITHDRAWN','CONFIRMATION_CONTESTED']);
const mismatch = () => new Error('TASK_BINDING_MISMATCH');

function projectJob(binding: TaskBinding, job: AutomationJobStatus, index: FulfillmentIndex) {
  const stage = job.stageReference ?? null, state = job.current.state;
  if (job.id !== binding.jobId || job.workflowReference !== binding.workflowReference || job.requestId !== binding.requestId ||
      job.current.projectId !== binding.projectId || job.current.agreementDigest !== binding.agreementDigest ||
      (job.obligation ?? null) !== binding.obligation || (binding.obligation === null ? stage !== null :
       !stage || !/^m[1-9][0-9]*$/.test(stage) || !job.projectState || job.milestoneState !== state)) throw mismatch();
  if (job.current.headEventHash !== index.expectedEventHash) throw new Error('DECISION_CHANGED_REFRESH_REQUIRED');
  const projectState = job.projectState ?? state;
  const applies = job.submitted && job.appliesToSavedSubmission && !!job.current.submissionId;
  const active = applies && !invalidated.has(projectState) && !invalidated.has(state);
  const decision = active && job.current.reviewId ? job.decisionForSavedSubmission : null;
  const accepted = decision === 'ACCEPT' && state === 'BUYER_CONFIRMED' && job.continuation?.acceptedForSavedSubmission === true;
  const rejected = decision === 'REJECT' && state === 'BUYER_REJECTED';
  const hint=job.stageFollowUp;
  const direction = () => {
    if (!hint) return undefined;
    if (!active || state!=='SUBMITTED' || decision || hint.head!==index.expectedStatementHash)
      throw new Error('DECISION_CHANGED_REFRESH_REQUIRED');
    const parties = { GO_AHEAD:'SUPPLIER', CHANGES_NEEDED:'SUPPLIER', REVIEW_SHARED:'BUYER',
      REVIEW_SUBMISSION:'BUYER', RECHECK_SCOPE:'PARTIES', REVIEW_PAUSE:'PARTIES' } as const;
    if (!Object.hasOwn(parties,hint.kind) || parties[hint.kind]!==hint.party) throw mismatch();
    let reference:string|null=null;
    if (hint.kind==='GO_AHEAD') {
      const grants=index.receipts.filter(r=>r.kind==='GO_AHEAD'&&r.obligation===stage&&r.statementId===hint.statementId);
      if (!hint.statementId || grants.length!==1 || grants[0]!.standing!=='IN_EFFECT' ||
          (grants[0]!.until && grants[0]!.until<=index.asOf)) throw new Error('DECISION_CHANGED_REFRESH_REQUIRED');
      reference=grants[0]!.id;
    }
    return { kind:hint.kind, party:hint.party, confirmEarlier:hint.confirmEarlier===true, receiptId:reference };
  };
  const followUp=direction();
  const matching = index.receipts.filter(r => r.kind === 'MILESTONE' && r.obligation === stage);
  if (accepted || rejected) {
    if (matching.length !== 1 || matching[0]!.standing !== (accepted ? 'ACCEPTED' : 'REJECTED')) throw mismatch();
  }
  const result = index.receipts.filter(r => r.kind === 'RESULT');
  if (result.length !== Number(index.resultIssued) || (result[0] && result[0].standing !== index.outcome)) throw mismatch();
  return {
    ...(followUp ? {followUp} : {}),
    stageReference: stage, stageState: applies ? state : null, projectState, outcome: index.outcome,
    appliesToSubmission: applies, stageAccepted: accepted, evidenceCoverage: index.coverage,
    receiptId: accepted || rejected ? matching[0]!.id : null,
    resultReceiptId: result[0]?.id ?? null, resultIssued: index.resultIssued,
    nextAction: !active ? (job.submitted ? 'RECONCILE_SUBMISSION' : 'REVIEW_SAVED_REQUEST') :
      followUp?.kind==='GO_AHEAD' ? 'REVIEW_NAMED_FILES' :
      followUp?.kind==='CHANGES_NEEDED' ? 'PREPARE_CORRECTION' :
      followUp?.kind==='REVIEW_SHARED' ? 'REVIEW_SHARED' :
      job.continuation?.nextAction ?? 'REVIEW_CURRENT_PROJECT',
  };
}

/** A projection for a previously bound source object. No review notes, identity, real
 * criterion IDs, filenames, share tokens, raw links or decision authority are forwarded.
 * A signed final result and one accepted stage are deliberately separate facts. */
export async function readTaskUpdate(client: NativeReader, source: TaskBinding, policy: VerificationPolicy = {}) {
  const binding = { ...source };
  const job = await client.getAutomationJob({ jobId: binding.jobId });
  const index = await readFulfillmentIndex(client, binding.projectId);
  const update = projectJob(binding, job, index);
  const receipts = [update.receiptId, update.resultReceiptId, update.followUp?.receiptId].filter((id): id is string => !!id);
  for (const receiptId of receipts) {
    await exportStageEvidence(client, { ...binding, receiptId }, 'RECEIPT', policy, index);
  }
  // Do not commit a stale read after an export, reauthorization or withdrawal.
  // An expiry or a paused grant can change the follow-up even if neither history head moved.
  const latestJob = job.stageFollowUp ? await client.getAutomationJob({ jobId: binding.jobId }) : job;
  const fresh = await readFulfillmentIndex(client, binding.projectId);
  if (index.expectedEventHash !== fresh.expectedEventHash || index.expectedStatementHash !== fresh.expectedStatementHash ||
      JSON.stringify(projectJob(binding, latestJob, fresh)) !== JSON.stringify(update)) throw new Error('DECISION_CHANGED_REFRESH_REQUIRED');
  return { ...update, asOf: fresh.asOf, verification: receipts.length ? 'VERIFIED_WITH_LIMITATIONS' as const : 'NO_FILE' as const,
    paymentVerified: false as const, executionAuthorized: false as const };
}
export type TaskUpdate = Awaited<ReturnType<typeof readTaskUpdate>>;
