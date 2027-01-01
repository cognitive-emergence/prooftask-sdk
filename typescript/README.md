# ProofTask SDK for TypeScript and JavaScript

```sh
npm install @prooftask/sdk
```

ProofTask keeps verifiable acceptance records: the agreed criteria, the exact delivered versions and the buyer's explicit
decision, signed by the issuer and checkable offline. [What a verifiable acceptance record is](https://prooftask.com/developers/verifiable-acceptance) ·
[Developer documentation](https://prooftask.com/developers) · [Sandbox](https://prooftask.com/developers/sandbox)

A client for the [Agent API](https://prooftask.com/api/agents/v1/openapi.json), generated from its OpenAPI contract, plus:

- webhook signature verification exactly as [project events](https://prooftask.com/developers/project-events.md) specify;
- idempotent request IDs;
- cursor pagination;
- typed errors;
- offline record verification with the published verifier (`verify-conformity.mjs`), run in a sandboxed child process.

No runtime dependencies. Node.js 22.13 or later.

## Quickstart

```ts
import { ProofTaskClient, newRequestId, constructWebhookEvent, type WebhookCreate } from '@prooftask/sdk';

const client = new ProofTaskClient({ token: process.env.PROOFTASK_AGENT_TOKEN });
const me = await client.getAgent();
const { project } = await client.getProject({ id: 'delivery_…' });

// Save the whole body (with its request ID) before sending. After an uncertain result, resend it unchanged.
const body: WebhookCreate = { requestId: newRequestId(), target: 'https://example.com/hooks/prooftask', projectIds: [project.taskId],
  eventTypes: ['acceptance.decided'], expiresAt: new Date(Date.now() + 7 * 86400000).toISOString(), confirmed: true };
const { subscription, secret } = await client.createProjectWebhook({ body });
```

A complete example that also runs a receiver and verifies a signed test request is in `examples/quickstart.ts`.
The repository's test suite runs it against a local ProofTask server.

## Check agreement options and prepare a record request

Check Bitcoin time proof and public registration separately before drafting. Each requires explicit opt-in.
Only a named person can bind a signer or sign. For an existing project, use its final outcome event
for acceptance, rejection or termination. The deciding rejection can precede the last review.

```ts
const options = (await client.getAgentCapabilities()).agreementOptions;
const { methods, workspaceSigningPolicy } = await client.getSigningMethods();
const id = project.taskId;
const view = await client.getProject({ id });
const record = view.recordIssuance;
if (record?.state === "PENDING" && record.canRequest && record.confirmationId) {
  const body = {
    expectedEventHash: view.project.headEventHash,
    automationRevision: view.automation.revision,
    input: { requestId: newRequestId(), agreementDigest: view.project.agreement.digest,
      confirmationId: record.confirmationId, maxCredits: 1 as const }
  };
  // Save the reviewed body. With approval, use client.requestResultIssuance({ id, body }).
}
```

Issuance requires separate permission and uses at most one authorized credit. If the supplier must
authorize payment, wait for that workspace. Confirm issuance by reading `recordIssuance.state` again.

## Methods

Every operation of the contract is a method named after its `operationId` in camelCase. Methods take one object:
path and query parameters by name, and the JSON request body as `body`. For example
`client.submitMaterials({ id, body })`, `client.listWebhookDeliveries({ subscriptionId, after })`.
Public bootstrap operations (`getCreationDocuments`, `previewOperationConfirmation`, `getAgentCapabilities`,
the connection flow) never receive the credential.

Types for every request and response schema are exported (`ProjectView`, `WebhookCreate`, …).

## Identity requirements

Read `(await client.getAgent()).subjectRequirements` before drafting. Keep the full `requirements` object in the draft.
Where the grant permits drafting, `discovery.own` describes the workspace's current options.
`discovery.invitation` and the public `sources` describe requests you can propose. Confirm access with the other
party. A check listed in `namedOnly` needs a named rule. A missing discovery field means availability is unknown.

A person decides whether to verify, authorize reuse or pay. A named rule accepts evidence strictly younger than
`maxAgeSeconds`, still valid at the action and still accepted by its source. Rechecking status alone does not
renew the check date. Read the project's action list again after a handoff. Never relax the agreed rule when a
source goes offline or a proof expires.

## Sign with the agent's own key

Available in 0.1.7. For a credential whose grant names the agent's Ed25519 key:

```ts
import { readFileSync } from 'node:fs';
import { ProofTaskClient, ed25519Signer } from '@prooftask/sdk';

const signer = ed25519Signer(readFileSync('agent-key.pem', 'utf8'), statement => {
  if (statement.act === 'AGREEMENT' && !agreementsIRead.has(statement.specificationDigest)) throw new Error('Not an agreement I read.');
});
// signer.publicKey is what startAgentConnection registers.
const client = new ProofTaskClient({ token: process.env.PROOFTASK_AGENT_TOKEN, signer });
```

The client asks for the statement an act would record, compares it with the request, signs it and sends the request again. A
statement that says something else throws `StatementMismatchError`; nothing is signed or recorded. For a key in a key service, pass
`{ sign: bytes => … }` that returns the 64-byte signature.

## Retries and request IDs

The client retries network failures, timeouts and transient 429 and 503 responses (two retries by default, honoring `retry-after` up to 60 seconds).
It retries a write only when its body carries a `requestId` (or `input.requestId` for project commands), and it resends
the exact same bytes. A write that still has no answer throws `ProofTaskTransportError` with `outcomeUnknown: true`:
resend the saved body with the same request ID. `newRequestId()` and `withRequestId(body)` create IDs.

An explicit `retryable: false` stops retries even for 429 and 503. Follow the error’s `nextAction`.
For a temporary refusal the server returns `retryable: true`, `nextAction: "RETRY_AFTER"` and
`retryAfterSeconds`. The list of codes is https://prooftask.com/developers/agent-errors.md (JSON: https://prooftask.com/developers/agent-errors.json).

## Pagination

`client.iterateWebhookDeliveries({ subscriptionId })` yields every page and follows `next` until it is `null`.
Pass `after` to resume from a saved checkpoint. `paginate()` and `rows()` are the generic helpers.

## Errors

Non-success answers throw a subclass of `ProofTaskApiError`: `BadRequestError` (400, 413), `AuthenticationError` (401),
`PermissionDeniedError` (403), `NotFoundError` (404), `ConflictError` (409), `RateLimitError` (429) or
`ServiceUnavailableError` (5xx). Each carries `status`, the stable `code`, and `nextAction`, `field`, `detail`,
`reason` and `humanUrl` when the server sent them.

## Webhooks

```ts
const hook = constructWebhookEvent({ secret, rawBody, headers: req.headers }); // throws WebhookVerificationError
if (hook.isTest) return; // acknowledge test requests, do not act on them
```

Pass the exact raw body bytes, before any JSON parsing. The signature is `v1=` + hex HMAC-SHA256 of
`timestamp + "." + raw body`; it is compared in constant time and the timestamp must be within five minutes.
A valid signature is not current authority: read the project before acting, and deduplicate by `eventId`.

### Pull mode (no public endpoint)

On a development machine without a public HTTPS endpoint, create the subscription with `delivery: 'PULL'` and no
`target`, then read and acknowledge its events:

```ts
import { pullWebhookEvents } from '@prooftask/sdk';

const { handled, rejected } = await pullWebhookEvents(client, { subscriptionId, secret,
  handle: hook => { console.log(hook.eventId, hook.event.type); } }); // deduplicate by eventId
```

Each pending row carries the body, `timestamp` and `signature` a push would carry; `constructPulledWebhookEvent({ secret, item })`
verifies one row exactly as a pushed request. Rows that fail verification are not acknowledged and stay pending.

Resolve the handler only after saving the event durably. If processing throws, earlier successful deliveries on
that page are still acknowledged. A lost acknowledgment can cause redelivery. Use the event ID for deduplication.

### Reconcile corrected records

Include `record.corrected` in the events you subscribe to. Existing subscriptions keep their selections.
The event links `correction.previousDigest` to `correction.digest`. A later correction or withdrawal can
supersede that event. At startup, or if events arrive out of order or with gaps, request a snapshot.
Supply an HTTPS target even for pull subscriptions. Preview sends no notification.

```ts
const preview = await client.previewProjectWebhook({ body: {
  projectId: project.taskId, eventType: 'record.corrected', target: 'https://example.com/hooks/prooftask'
} });
const version = preview.recordVersion;
if (!version?.current || version.current.contested) {
  throw new Error('Pause synchronization and review the project');
}
const record = await client.getRecord({ id: project.taskId });
```

The preview body describes a past event and can be null. Verify the downloaded record, its current status
and its match to `version.current.digest` before saving the digest and `version.asOfSequence` together.
Keep the newer cursor on a late response. Pause on unavailable status or verification errors.
If the download and preview disagree, request a fresh snapshot.

## Offline record verification

```ts
import { verifyRecordOffline } from '@prooftask/sdk';
const { outcome, report } = await verifyRecordOffline({ record: savedRecordFile, trust: trustBundle });
```

This runs the published `verify-conformity.mjs` (shipped in `verifier/`) in a child process that can read only the
verifier and a temporary directory with your files. It makes no network requests. Without `trust`, the record's keys are
accepted only when they match the ProofTask keys pinned in the verifier. Read `report.reasons`: they name what the check
did not prove.

For a downloaded result record, `outcome` and the exit code describe the signed delivery history. If your workflow requires public registration, also require `report.registration?.status === 'VERIFIED'` and inspect its binding and timestamp status. A pending or failed registration can accompany a verified delivery history.

## Cite a delivery, decision or criterion offline

Use Node.js 24 and the bundled verifier with a complete, authorized result and an independently trusted ProofTask trust bundle.

```ts
import { verifyResultReference } from '@prooftask/sdk';
import { readFileSync } from 'node:fs';

const input = { record: readFileSync('record.json'), trust: readFileSync('trust.json') };
const root = await verifyResultReference({ ...input, address: 'record' });
if (root.selection !== 'RESOLVED') throw Error(root.error);
console.log(root.targets); // Choose the exact delivery, decision or criterion after review.
const address = process.argv[2];
if (!address || !root.targets?.includes(address)) throw Error('Supply one listed address');
const selected = await verifyResultReference({ ...input, address });
if (selected.selection !== 'RESOLVED') throw Error(selected.error);

// Save selected.citation with the order. In a later check, supply the saved citation.
const checked = await verifyResultReference({ ...input, expectedReference: selected.citation });
if (checked.selection !== 'MATCH') throw Error(checked.error);
console.log(checked.fact, checked.currentStatus, checked.reasonCodes);
```

Pass `predecessors` for revised agreements and `status` for an independent signed status observation. `verifierPath`
can override the executable script. Only supply a path you trust.

`RESOLVED` locates a historical fact. `MATCH` confirms a previously saved citation against the same snapshot.
`MISMATCH` and `UNAVAILABLE` give no fact. Stop on either result or an exception. Review the separate current
status and verification limits before relying on the fact. A citation grants no access. A single decision
establishes neither project acceptance nor permission to pay. See [result addressing](https://prooftask.com/developers/result-addressing-v1.md).

## Continuous results

For a cooperation whose results keep arriving, each party sends its own records with a record key (`ptx_…`). A signed-in
person creates the key on the cooperation page; it is not an Agent credential, so these helpers have their own client.
Available in 0.1.7.

```ts
import { ContinuousResultsClient, verifyResult } from '@prooftask/sdk';

const results = new ContinuousResultsClient({ key: process.env.PROOFTASK_RECORD_KEY! });
const sent = await results.sendRecords([{ item: 'conversation-1024', at: '2026-10-01T10:00:00Z' }], { completeThrough: '2026-10-02T00:00:00Z' });
for (const refused of sent.errors) console.error(refused.index, refused.reason, refused.item);

const { batches } = await results.listBatches();          // needs a key that may read
const signed = batches.find(batch => batch.version >= 1);
if (signed) {
  const file = await results.getResult(signed.id);        // { version: 1 } reads an earlier version
  if (!verifyResult(file, publicKeyPem)) throw new Error('Do not use this file');
}
```

`sendRecords` answers 200 when the request is accepted and lists each refused record under `errors` with a typed
`reason` (`RECORD_ERROR_REASONS`); the other records are kept. Sending the same record again changes nothing, so the call
is retried, and a `429` waits for `Retry-After` first. A refused request raises the errors below, for example
`PermissionDeniedError` with `code` `EXECUTION_FORBIDDEN_KEY_CANNOT_READ`. `verifyResult` makes no network request: it
checks the signature, that the readable values are exactly the signed ones, and the item list. `publicKeyPem` is a key
of the [trust bundle](https://prooftask.com/.well-known/prooftask-trust-bundle.json) that you obtained yourself. A
result states a count under agreed rules; it never orders a payment. Under rules of version 2 the count is signed
before anyone confirms it: `verifyConfirmation(file, publicKeyPem)` checks the separate signed `confirmation` member and
returns false for a count nobody has confirmed. See the
[quickstart](https://prooftask.com/developers/quickstart-continuous-results.md).

## Development

Source: [cognitive-emergence/prooftask-sdk](https://github.com/cognitive-emergence/prooftask-sdk/tree/main/typescript),
a read-only copy synced from ProofTask's main repository. The files in `src/generated/` are generated from the Agent API
contract; never edit them. `npm run typecheck` checks the source; `npm pack` builds `dist/` and copies the offline verifier.
Report problems through [ProofTask support](https://prooftask.com/support).

## Stage references and decision records

Pass the milestone's own ID as `obligation` when you prepare its job. Keep the saved job ID and your workflow reference private. The job's `stageReference` tells you which decision record belongs to it.

Call `exportFulfillment` with `{ view: 'INDEX' }` to list the available decision records without file names or free text. Choose one and request it with `view: 'RECEIPT'`, or the whole project version with `'MANIFEST'`. Check the file with the offline verifier. It states what was recorded at the time of export, so read the index again before you act on it.

### Keep a delivery next to its source task

Save the result of `bindPreparedJob(job)` with its source object before submitting. Use `readTaskUpdate(client, binding, { trust })` after a signed event or on refresh. Supply issuer trust obtained independently. Keep the stage decision, final outcome and evidence coverage in separate fields.

`readFulfillmentIndex(client, projectId)` lists available references. Select one explicitly, then call `exportStageEvidence(client, { projectId, agreementDigest, receiptId }, 'RECEIPT', { trust })`. Use `'MANIFEST'` for a broader export when authorized. Use `verifyStageEvidence(file, { agreementDigest, receiptId }, { trust })` offline. A verified snapshot still needs a fresh status check. `checkStagePermission` checks a specific statement and matching file fingerprints. The person responsible for execution must confirm the permitted action.

### Replace one file in an existing delivery

Keep the binding returned by `bindPreparedJob` for the current submitted job. Use the heads from the
project the supplier reviewed and identify the old file by criterion, reference and fingerprint together.
The SDK reads the bound submission and prepares the full list for that milestone.

```ts
import { prepareFileReplacement } from '@prooftask/sdk';

const { project } = await client.getProject({ id: binding.projectId });
const job = await prepareFileReplacement(client, binding, {
  requestId, // fresh UUID v4, saved for identical retries
  expectedEventHash: project.headEventHash,
  expectedStatementHash: project.stageStatements?.head ?? null,
  criterionId: 'films',
  previous: { reference: shortV1.reference, sha256: shortV1.sha256 },
  replacement: shortV2, // name, size, sha256 and credential-free reference
  summary: 'Corrected the captions on the short cut.',
});
```

Show the supplier `job.prepared.envelope.input` with every file and reference. Before calling
`submitAutomationJob` with their explicit confirmation, recheck the project and statement heads.
A changed head requires another review. A new file receives no automatic permission. Use the private
project page for sealed materials. Keep the prepared job inside the authorized workspace.

## Changelog

- **0.1.7** Stage references, draft schedules for milestones and `exportFulfillment` for the record of one decision in the generated Agent API types. Helpers to bind a saved job to its source, read a short status update, replace one file and check a decision record offline.
- **0.1.6** Call `await client.issuerUrls()` to resolve public `did` and `issuerDiscovery` URLs from capabilities. Fetch those without credentials. Partial or unexpected overrides fail closed. Discovery leaves the API origin unchanged and does not establish trust or change the issuer of a historical record.
- **0.1.5** Pull pending webhook events with `pullWebhookEvents` and validate retrieved events with `constructPulledWebhookEvent`. Subscribe to `record.corrected` and reconcile replacements through `previewProjectWebhook` and `recordVersion`. Includes the current generated types and offline verifier.
- **0.1.4** Offline verification reports the public rules fixed by each agreement and the identity evidence recorded for each action. A selective presentation identifies the original events it withholds.
- **0.1.3** The bundled offline verifier checks signed session observations and public registration attached to downloaded result records. Use `previewProjectWebhook` to see what an authorized project callback would disclose.
- **0.1.2**: agreement creation supports the optional `bitcoinTimeProof` field (default `false`). The offline verifier checks RFC 3161 evidence for individual agreement events and issued records.
- **0.1.1**: the source is public at cognitive-emergence/prooftask-sdk, and the package's `repository` points there.
  Updated README and package metadata. No API change.
- **0.1.0**: first release.

## License

Apache License, Version 2.0. See [`LICENSE`](LICENSE). Only the SDKs and the offline verifier are open source; the ProofTask service is proprietary.

### Run four local integrations

From this SDK's source directory run the following with Node.js 24. Use an independently acquired verifier,
a complete authorized record and the corresponding trust bundle. Choose IDs from the listed addresses.
Use a decision about that delivery and a criterion recorded in that decision. For revisions, add the
necessary predecessor paths at the end of both commands (use `--predecessor=PATH` for the verifier).

```sh
node ../verifiers/verify-conformity.mjs record.json trust.json --address=record
node examples/result-references.mjs ../verifiers/verify-conformity.mjs record.json trust.json DELIVERY_ID DECISION_ID CRITERION_ID
```

The invoice cites the record, the ERP cites the delivery, the agent checks a criterion and the escrow
reviewer checks one vote. The example stores the four pins temporarily to demonstrate round trips.
It does not validate any invoice amount, grant access, contact a provider or move money.
