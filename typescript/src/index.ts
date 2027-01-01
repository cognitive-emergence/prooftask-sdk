export { ProofTaskClient, SDK_VERSION, type ClientOptions } from './client.ts';
export { OPERATIONS, API_BASE_PATH, type OperationArgs, type OperationResults } from './generated/operations.ts';
/** New delivery windows may span 180 days. For a longer reporting period,
 * arrange a separate report delivery after the reporting period ends. */
export const DELIVERY_PERIODS = ['P1W', 'P2W', 'P1M', 'P3M'] as const;
export type DeliveryPeriod = typeof DELIVERY_PERIODS[number];
export { API_VERSION } from './generated/types.ts';
export type * from './generated/types.ts';
export type { OperationSpec, RequestOptions, Page } from './core.ts';
export * from './errors.ts';
export { ed25519Signer, checkAgentStatement, signRequest, StatementMismatchError, type AgentSigner, type AgentStatement } from './signing.ts';
export { newRequestId, withRequestId, isRequestId, requestIdOf } from './request-id.ts';
export { paginate, rows } from './pagination.ts';
export { verifyWebhookSignature, constructWebhookEvent, constructPulledWebhookEvent, pullWebhookEvents, signWebhookPayload, SIGNATURE_HEADER, NEXT_SIGNATURE_HEADER, TIMESTAMP_HEADER, EVENT_ID_HEADER, DELIVERY_ID_HEADER,
  DEFAULT_TOLERANCE_SECONDS, type VerifyWebhookInput, type VerifiedWebhook, type HeaderSource, type PulledWebhookEvent, type PullClient } from './webhooks.ts';
export { verifyRecordOffline, verifyResultReference, defaultVerifierPath, type OfflineVerificationInput, type OfflineVerificationResult,
  type ExpectedCitation, type ResultCitation, type ResultReferenceInput, type ResultReferenceReport } from './verify.ts';
export { ContinuousResultsClient, verifyResult, verifyConfirmation, RECORD_ERROR_REASONS, BATCH_STATES, BATCH_HOLDS, RESULT_TYPE, CONFIRMATION_TYPE, type ContinuousResultsOptions, type ContinuousRecord, type RecordTime, type RecordError, type RecordErrorReason,
  type SendRecordsOptions, type SendRecordsResult, type Batch, type BatchCounts, type BatchHold, type BatchList, type BatchResult, type BatchCount, type BatchConfirmation, type ConfirmationMethod, type SignedVersion, type BatchState, type GetResultOptions, type ResultFile, type ResultFileStatus } from './continuous-results.ts';
export { bindPreparedJob, readTaskUpdate, type NativeReader, type TaskUpdate, type TaskBinding } from './native-task.ts';
export { readFulfillmentIndex, exportStageEvidence, verifyStageEvidence, checkStagePermission, type VerificationPolicy } from './stage-evidence.ts';
export { prepareFileReplacement, type FileReplacement } from './file-replacement.ts';
