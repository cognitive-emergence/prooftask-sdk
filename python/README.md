# ProofTask SDK for Python

```sh
pip install prooftask
```

ProofTask keeps verifiable acceptance records: the agreed criteria, the exact delivered versions and the buyer's explicit
decision, signed by the issuer and checkable offline. [What a verifiable acceptance record is](https://prooftask.com/developers/verifiable-acceptance) ·
[Developer documentation](https://prooftask.com/developers) · [Sandbox](https://prooftask.com/developers/sandbox)

A client for the [Agent API](https://prooftask.com/api/agents/v1/openapi.json), generated from its OpenAPI contract, plus
webhook signature verification, idempotent request IDs, pagination and typed errors.
Standard library only, Python 3.9 or later.

**Offline record verification: `prooftask.conformity`.** An independent verifier for Conformity
records, written from the [published specification](https://github.com/cognitive-emergence/tsto-spec/tree/main/conformity)
and [the implementer's guide](https://prooftask.com/developers/conformity-verifier.md), not ported from the JavaScript
verifier. It passes the whole
[conformance suite](https://github.com/cognitive-emergence/tsto-spec/tree/main/conformity/conformance/conformity-1). Ed25519 verification is a pure-Python
RFC 8032 implementation tested against the RFC vectors, so the package stays dependency-free.

```python
from prooftask.conformity import verify_record
report = verify_record(open("record.json", "rb").read(), {"issuers": {"https://issuer.example": [
    {"id": "key-1", "publicKeyPem": PEM, "status": "ACTIVE"}]}})
print(report["status"], report["reasons"])   # INVALID, INDETERMINATE, PARTIAL_DISCLOSURE or VERIFIED_WITH_LIMITATIONS
```

or `python -m prooftask.conformity ARTIFACT TRUST [OPTIONS.json]` (exit 0 verified, 1 INVALID, 3 INDETERMINATE, 2 usage).
`python -m prooftask.conformity --statement LOCALE ARTIFACT TRUST [OPTIONS.json]` prints the evidence statement, a
printable HTML reading of the record (the same document the browser and command-line verifiers produce).
You supply the trusted issuer keys. Package verification checks RFC 3161 tokens and OpenTimestamps proofs offline
against the bundled Sectigo root and Bitcoin checkpoint. You can supply your own `anchor_trust` (CLI option
`anchorTrust`) with `timeStampRoots`, `bitcoin` and optional `timeStampPolicyOids`. ECDSA timestamp signatures
use the system `openssl dgst` command. RSA timestamps and Bitcoin proofs use Python's standard library.

For a partitioned record, pin both the record key (`record-launch-…`) and the independent status key
(`status-launch-…`) under the same issuer. Pass `status_log` or `status_list` and a trusted UTC `checked_at`
such as `2026-12-18T10:00:00.000Z` (CLI options `statusLog`, `statusList` and `checkedAt`). Read
`report["standing"]["status"]` separately from the signature verdict. Without a source the member is omitted.
A missing clock, expired source or mismatched partition gives `NOT_CHECKED`. A legacy source without a clock
describes only its signed observation time.

Typed event evidence identifies each signed event and checks its chain prefix. Each event reports its recorder time
separately from the independent upper bound, which includes the token's accuracy and requires revocation coverage.
The assurance label describes the service declared by the package supplier. Use the [Node.js verifier](https://prooftask.com/developers/verify-conformity.mjs)
to check the product status statement in the ProofTask result record wrapper (`prooftask-result-record-*.json`, with the product trust bundle).

## Cite a delivery, decision or criterion offline

This optional helper calls the [local verifier](https://prooftask.com/developers/verify-conformity.mjs)
using Node.js 24 on PATH. Obtain the executable script and a ProofTask trust bundle independently.
Use only a script you trust. The Python Conformity verifier continues to work without Node.js.

```python
from pathlib import Path
from prooftask import verify_result_reference

inputs = dict(record=Path("record.json").read_bytes(), trust=Path("trust.json").read_bytes(),
              verifier_path="verify-conformity.mjs")
root = verify_result_reference(**inputs, address="record")
if root["selection"] != "RESOLVED":
    raise ValueError(root["error"])
print(*root["targets"], sep="\n")
address = input("Choose a listed delivery, decision or criterion address: ")
if address not in root["targets"]:
    raise ValueError("Unknown address")
selected = verify_result_reference(**inputs, address=address)
if selected["selection"] != "RESOLVED":
    raise ValueError(selected["error"])

# Save selected["citation"] with the order. In a later check, supply the saved citation.
checked = verify_result_reference(**inputs, expected_reference=selected["citation"])
if checked["selection"] != "MATCH":
    raise ValueError(checked["error"])
print(checked["fact"], checked["currentStatus"], checked["reasonCodes"])
```

Pass `predecessors` for revised agreements and `status` for an independent signed status observation.

`RESOLVED` locates a historical fact. `MATCH` confirms a previously saved citation against the same snapshot.
`MISMATCH` and `UNAVAILABLE` give no fact. Stop on either result or an exception. Review the separate current
status and verification limits before relying on the fact. A citation grants no access. A single decision
establishes neither project acceptance nor permission to pay. See [result addressing](https://prooftask.com/developers/result-addressing-v1.md).

## Quickstart

```python
import os
from datetime import datetime, timedelta, timezone
from prooftask import ProofTaskClient, new_request_id, construct_webhook_event

client = ProofTaskClient(token=os.environ["PROOFTASK_AGENT_TOKEN"])
me = client.get_agent()
project = client.get_project(id="delivery_...")["project"]

# Save the whole body (with its request ID) before sending. After an uncertain result, resend it unchanged.
body = {"requestId": new_request_id(), "target": "https://example.com/hooks/prooftask", "projectIds": [project["taskId"]],
        "eventTypes": ["acceptance.decided"], "expiresAt": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(timespec="milliseconds").replace("+00:00", "Z"), "confirmed": True}
created = client.create_project_webhook(body=body)
```

`examples/quickstart.py` also runs a receiver and verifies a signed test request. The repository's test suite runs it
against a local ProofTask server.

## Check agreement options and prepare a record request

Check Bitcoin time proof and public registration separately before drafting. Each requires explicit opt-in.
Only a named person can bind a signer or sign. For an existing project, use its final outcome event
for acceptance, rejection or termination. The deciding rejection can precede the last review.

```python
options = client.get_agent_capabilities().get("agreementOptions")
signing = client.get_signing_methods()
project_id = project["taskId"]
view = client.get_project(id=project_id)
record = view.get("recordIssuance")
if record and record["state"] == "PENDING" and record["canRequest"] and record.get("confirmationId"):
    body = {
        "expectedEventHash": view["project"]["headEventHash"],
        "automationRevision": view["automation"]["revision"],
        "input": {"requestId": new_request_id(), "agreementDigest": view["project"]["agreement"]["digest"],
                  "confirmationId": record["confirmationId"], "maxCredits": 1},
    }
    # Save the reviewed body. With approval, use client.request_result_issuance(id=project_id, body=body).
```

Issuance requires separate permission and uses at most one authorized credit. If the supplier must
authorize payment, wait for that workspace. Confirm issuance by reading `recordIssuance.state` again.

## Methods

Every operation is a method named after its `operationId` in snake_case, with keyword arguments: path and query
parameters in snake_case (`subscription_id`, `project_id`) and the JSON request `body`. Request and response shapes are
`TypedDict`s in `prooftask.types`.

## Identity requirements

Read `client.get_agent().get("subjectRequirements")` before drafting. Keep the full `requirements` object in the draft.
Where the grant permits drafting, `discovery.own` describes the workspace's current options.
`discovery.invitation` and the public `sources` describe requests you can propose. Confirm access with the other
party. A check listed in `namedOnly` needs a named rule. A missing discovery field means availability is unknown.

A person decides whether to verify, authorize reuse or pay. A named rule accepts evidence strictly younger than
`maxAgeSeconds`, still valid at the action and still accepted by its source. Rechecking status alone does not
renew the check date. Read the project's action list again after a handoff. Never relax the agreed rule when a
source goes offline or a proof expires.

## Sign with the agent's own key

Available in 0.1.6. For a credential whose grant names the agent's Ed25519 key, pass a function that signs bytes.
The standard library has no Ed25519; this example uses the `cryptography` package:

```python
from cryptography.hazmat.primitives.serialization import load_pem_private_key

key = load_pem_private_key(open("agent-key.pem", "rb").read(), None)

def review(statement, request):
    if statement.get("act") == "AGREEMENT" and statement["specificationDigest"] not in agreements_i_read:
        raise ValueError("Not an agreement I read.")

client = ProofTaskClient(token=os.environ["PROOFTASK_AGENT_TOKEN"], sign=key.sign, review=review)
```

The client asks for the statement an act would record, compares it with the request, signs it and sends the request again. A
statement that says something else raises `StatementMismatchError`; nothing is signed or recorded.

## Retries, pagination, errors

- Network failures, timeouts and transient 429 and 503 responses are retried (two retries by default). A write is retried only when its body
  carries a `requestId`, with the exact same bytes. `ProofTaskTransportError.outcome_unknown` means: resend the saved body.
  An explicit `retryable: false` stops retries even for 429 and 503. Follow the error’s `next_action`.
  For a temporary refusal the server returns `retryable: true`, `nextAction: "RETRY_AFTER"` and
  `retryAfterSeconds`. The list of codes is https://prooftask.com/developers/agent-errors.md (JSON: https://prooftask.com/developers/agent-errors.json).
- `client.iterate_webhook_deliveries(subscription_id=...)` yields every page and follows `next`; `paginate()` is generic.
- Non-success answers raise `BadRequestError`, `AuthenticationError`, `PermissionDeniedError`, `NotFoundError`,
  `ConflictError`, `RateLimitError` or `ServiceUnavailableError`, all `ProofTaskApiError` with `status`, `code`,
  `next_action`, `field`, `detail`, `reason` and `human_url`.

## Webhooks

```python
hook = construct_webhook_event(secret, raw_body, request_headers)  # raises WebhookVerificationError
if hook.is_test:
    return  # acknowledge test requests, do not act on them
```

Pass the exact raw body bytes. The signature is `v1=` + hex HMAC-SHA256 of `timestamp + "." + raw body`, compared with
`hmac.compare_digest`; the timestamp must be within five minutes.

### Pull mode (no public endpoint)

On a development machine without a public HTTPS endpoint, create the subscription with `"delivery": "PULL"` and no
`target`, then read and acknowledge its events:

```python
def handle(hook):
    print(hook.event_id, hook.event["type"])  # deduplicate by event_id

pull_webhook_events(client, subscription_id, secret, handle)  # returns {"handled": n, "rejected": m}
```

Each pending row carries the body, `timestamp` and `signature` a push would carry; `construct_pulled_webhook_event(secret, row)`
verifies one row exactly as a pushed request. Rows that fail verification are not acknowledged and stay pending.

## Continuous results

For a cooperation whose results keep arriving, each party sends its own records with a record key (`ptx_…`). A signed-in
person creates the key on the cooperation page; it is not an Agent credential, so these helpers have their own client.
Available in 0.1.6.

```python
import os
from prooftask import ContinuousResultsClient, verify_result

results = ContinuousResultsClient(os.environ["PROOFTASK_RECORD_KEY"])
sent = results.send_records([{"item": "conversation-1024", "at": "2026-10-01T10:00:00Z"}], complete_through="2026-10-02T00:00:00Z")
for refused in sent["errors"]:
    print(refused["index"], refused["reason"], refused.get("item"))

signed = next((batch for batch in results.list_batches()["batches"] if batch["version"] >= 1), None)  # needs a key that may read
if signed:
    file = results.get_result(signed["id"])  # version=1 reads an earlier version
    if not verify_result(file, public_key_pem):
        raise SystemExit("Do not use this file")
```

`send_records` answers when the request is accepted and lists each refused record under `errors` with its `reason`; the
other records are kept. Sending the same record again changes nothing, so the call is retried, and a `429` waits for
`Retry-After` first. A refused request raises the typed errors, for example `PermissionDeniedError` with `code`
`EXECUTION_FORBIDDEN_KEY_CANNOT_READ`. `verify_result` makes no network request and uses only this package: it checks
the signature, that the readable values are exactly the signed ones, and the item list. `public_key_pem` is a key of the
[trust bundle](https://prooftask.com/.well-known/prooftask-trust-bundle.json) that you obtained yourself. A result
states a count under agreed rules; it never orders a payment. Under rules of version 2 the count is signed before
anyone confirms it: `verify_confirmation(file, public_key_pem)` checks the separate signed `confirmation` member and
returns False for a count nobody has confirmed. See the
[quickstart](https://prooftask.com/developers/quickstart-continuous-results.md).

## Development

Source: [cognitive-emergence/prooftask-sdk](https://github.com/cognitive-emergence/prooftask-sdk/tree/main/python),
a read-only copy synced from ProofTask's main repository. `src/prooftask/_generated_*.py` are generated from the Agent
API contract; never edit them. `python3 -I tests/test_sdk.py` and `python3 -I tests/test_conformity.py` run the unit
tests. Report problems through [ProofTask support](https://prooftask.com/support).

## Issuer discovery

Call `ProofTaskClient().issuer_urls()` for the public `did` and `issuerDiscovery` URLs of the current service.
Read those documents without credentials. The API client keeps using its original business origin. Discovery does
not establish trust or replace the signed issuer on a historical record. Invalid or incomplete overrides raise
`ValueError`. The method makes a public capabilities request and never follows a link to another server.

## Stage references and decision records

Pass the milestone's own ID as `obligation` when you prepare its job. Keep the saved job ID and your workflow reference private. The job's `stageReference` tells you which decision record belongs to it.

Call `export_fulfillment` with the `INDEX` view to list the available decision records without file names or free text. Pass both expected hashes and request one with `RECEIPT` and its ID, or the whole project version with `MANIFEST`. Check the file with the offline verifier. It states what was recorded at the time of export, so read the index again before you act on it.

## Changelog

- **0.1.6** Stage references, draft schedules for milestones and `export_fulfillment` for the record of one decision in the generated Agent API types.
- **0.1.5** Discover independent issuer URLs, pull signed project events and reconcile corrections. Includes offline verification support for independent issuer status evidence.

- **0.1.4** Offline verification reports the public rules fixed by each agreement and the identity evidence recorded for each action. A selective presentation identifies the original events it withholds.
- **0.1.3** Use `--result-file` to verify the public registration attached to a downloaded result record and inspect its signed session observations. Use `preview_project_webhook` to see what an authorized project callback would disclose.
- **0.1.2**: agreement creation supports the optional `bitcoinTimeProof` field (default `false`). The offline verifier checks RFC 3161 evidence for individual agreement events and issued records.
- **0.1.1**: the source is public at cognitive-emergence/prooftask-sdk, and the project's `Source` URL points there.
  Updated README and project metadata; the unit tests also run outside the ProofTask repository. No API change.
- **0.1.0**: first release.

## License

Apache License, Version 2.0. See [`LICENSE`](LICENSE). Only the SDKs and the offline verifier are open source; the ProofTask service is proprietary.

### Inspect session evidence in a private delivery record

With the JSON downloaded from the delivery page (or its full native Package) and independently obtained Conformity issuer keys, run:

```sh
python -m prooftask.conformity --sessions receipt.json issuer-trust.json
```

For a downloaded result file, `uncheckedResultFileFields` lists any accompanying registration proof, status statement or private openings outside this session inspection.

The output contains the verification report and the recorded account, action, session method and timestamps for each signed observation. It can contain buyer and supplier identifiers. A missing observation contributes no row. Use the report for independent timestamp evidence and its remaining limitations. A recorded sign-in or passkey check establishes the issuer's observation of that session. A party signature on a particular decision requires separate evidence.

When a supplier authorizes a proposal in advance, the corresponding session rows include `supplierAuthorizedAt`. This is the signed proposal publication time. The later `recordedAt` is when the buyer's agreement triggered the recorded response or submission. For prepared materials, the inspector recomputes the original commitment from the submitted summary, items and nonce.

### Verify a downloaded result file

Run `python -m prooftask.conformity --result-file receipt.json issuer-trust.json` with the Conformity issuer keys you trust. The command verifies the signed delivery and its session evidence offline. If the agreement includes public registration, the report also checks the log's signed tree head, salted issuance commitment and Merkle inclusion proofs. A later logged status identifies its sequence. A tree head can carry an RFC 3161 timestamp. Bitcoin evidence belongs to the individually selected record.

Read `registration.status` for the registration outcome and `uncheckedResultFileFields` for any accompanying status statement outside this inspection. For a private agreement, `privateContent` reports how many fields were opened, remain sealed or failed verification. Supply a separate disclosure file with the following command.

```sh
python -m prooftask.conformity --result-file receipt.json issuer-trust.json --openings selected-openings.json
```

The separate file takes precedence over openings embedded in the receipt. `privateContentSource` identifies the selected input. If both are present, the embedded openings are listed under `uncheckedResultFileFields`. The command recomputes each salted field commitment against the signed record and its verified workflow documents. It prints counts without printing values or salts. A mismatched disclosure returns exit code 1 and the signed history keeps its own verdict.

A verified registration describes the supplied tree head at its recorded time. Exit code 1 signals a failed check. Exit code 3 signals an agreed, issued record whose registration is pending or missing. The signed delivery decision remains available in the report.
