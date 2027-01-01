import type { ProofTaskClient } from './client.ts';
import type { TaskBinding } from './native-task.ts';
import type { File, SubmissionItem } from './generated/types.ts';

type ReplacementClient = Pick<ProofTaskClient, 'getAutomationJob' | 'getProject' | 'prepareAutomationJob'>;
export interface FileReplacement {
  /** A fresh UUID for this replacement. Reuse only for an identical retry. */
  requestId: string;
  expectedEventHash: string;
  expectedStatementHash: string | null;
  criterionId: string;
  previous: { reference: string; sha256: string };
  replacement: File & { reference: string };
  summary: string;
  criterionSummary?: string;
}

const stale = () => new Error('DECISION_CHANGED_REFRESH_REQUIRED');
const invalid = () => new Error('INVALID_FILE_REPLACEMENT');

function fileVersion(value: File) {
  // No opaque private commitments, raw originals, credentials or extension fields
  // in a newly prepared job. Never include a bad input value in errors.
  const {name,size,sha256,reference} = value;
  if (typeof reference!=='string'||reference!==reference.trim()||reference.length>2048||
      typeof name!=='string'||!name.trim()||name.length>255||!Number.isSafeInteger(size)||size<0||size>2**31||
      !/^[a-f0-9]{64}$/.test(sha256)) throw invalid();
  let url: URL;
  try { url=new URL(reference); } catch { throw invalid(); }
  if (!['urn:','https:'].includes(url.protocol)||url.hash||url.username||url.password||
      [...url.searchParams.keys()].some(key=>/token|secret|password|credential|signature|authorization|api.?key|^sig$|^key$/i.test(key))||
      (/^urn:sha256:/i.test(reference)&&reference!=='urn:sha256:'+sha256)) throw invalid();
  return {name,size,sha256,reference};
}

function replaceOne(items: SubmissionItem[], change: FileReplacement) {
  const replacement=fileVersion(change.replacement);
  if (replacement.sha256===change.previous.sha256) throw invalid();
  let count=0;
  const materials=items.map(({criterionId,summary,files,references})=>{
    if (!files?.length||references?.length!==files.length||new Set(references).size!==files.length) throw invalid();
    const versions=files.map(fileVersion);
    if (new Set(versions.map(f=>f.reference)).size!==files.length||versions.some(f=>!references.includes(f.reference))) throw invalid();
    if (criterionId!==change.criterionId) return {criterionId,summary,files:versions,references};
    const index=versions.findIndex(f=>f.reference===change.previous.reference&&f.sha256===change.previous.sha256);
    if (index<0||versions.some((f,n)=>n!==index&&f.reference===replacement.reference)) throw invalid();
    count++;
    return {criterionId,summary:change.criterionSummary??summary,files:versions.with(index,replacement),
      references:references.map(ref=>ref===change.previous.reference?replacement.reference:ref)};
  });
  if (count!==1) throw invalid();
  return materials;
}

/** Prepare only. Read the exact submission owned by the bound job, preserve the
 * complete milestone, and issue a new unsigned request. The caller must show
 * prepared.envelope.input for confirmation before submitAutomationJob. */
export async function prepareFileReplacement(client: ReplacementClient, binding: TaskBinding, input: FileReplacement) {
  const source={...binding},change=structuredClone(input);
  const {projectId,agreementDigest,obligation,workflowReference,jobId}=source;
  const status=await client.getAutomationJob({jobId});
  const {current}=status;
  if (status.id!==jobId||status.requestId!==source.requestId||status.workflowReference!==workflowReference||
      (status.obligation??null)!==obligation||current.projectId!==projectId||current.agreementDigest!==agreementDigest)
    throw new Error('TASK_BINDING_MISMATCH');
  if (!status.submitted||!status.appliesToSavedSubmission||!current.submissionId||
      current.headEventHash!==change.expectedEventHash||!['SUBMITTED','CHANGES_REQUESTED','AWAITING_EVIDENCE'].includes(current.state)||
      current.automationMode!=='AGENT'||!current.availableActions.includes('SUBMIT_MATERIALS')) throw stale();
  const read=async()=>{
    const {project,privateContent}=await client.getProject({id:projectId});
    if (privateContent) throw new Error('PRIVATE_CONTENT_NOT_SUPPORTED');
    if (project.taskId!==projectId||project.agreement.digest!==agreementDigest||
        project.headEventHash!==change.expectedEventHash||(project.stageStatements?.head??null)!==change.expectedStatementHash) throw stale();
    return project;
  };
  const project=await read();
  const event=project.events.find(e=>e.id===current.submissionId&&e.kind==='SUBMIT'&&e.requestId===source.requestId);
  if (!event||event.payload.agreementDigest!==agreementDigest||(event.payload.obligation??null)!==obligation||
      !Array.isArray(event.payload.items)) throw stale();
  const materials=replaceOne(event.payload.items,change);
  const job=await client.prepareAutomationJob({body:{projectId,workflowReference,requestId:change.requestId,
    ...(obligation?{obligation}:{}),summary:change.summary,materials}});
  const {envelope}=job.prepared, prepared=envelope.input;
  if (job.stale||job.submitted||job.prepared.projectId!==projectId||job.workflowReference!==workflowReference||
      envelope.expectedEventHash!==change.expectedEventHash||prepared.previousSubmissionId!==current.submissionId||
      prepared.agreementDigest!==agreementDigest||(prepared.obligation??null)!==obligation||
      prepared.requestId!==change.requestId.toLowerCase()||prepared.respondsToReviewId!==current.reviewId) throw stale();
  await read();
  return job;
}
