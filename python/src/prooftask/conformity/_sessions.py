"""ProofTask session observations from an authenticated native package."""

import re

from ._json import is_integer, same
from .verifier import canonical_time, critical_manifest, epoch_ms, json_digest

PRIVATE_CONTENT = "com.prooftask.private-content"
# ProofTask's sign-in methods and agent actions in the neutral vocabularies (mirrors src/acceptance/action-attribution.ts).
SESSION_METHODS = {"EMAIL_CODE": {"category": "PASSWORDLESS", "id": "com.prooftask.session.email-code"},
                   "GOOGLE": {"category": "FEDERATED_LOGIN", "id": "https://accounts.google.com"},
                   "GITHUB": {"category": "FEDERATED_LOGIN", "id": "https://github.com"},
                   "APPLE": {"category": "FEDERATED_LOGIN", "id": "https://appleid.apple.com"},
                   "WORKSPACE_SSO": {"category": "ENTERPRISE_SSO"}}
AGENT_ACTION_SCOPE = {"CREATE_PROJECT": "AGREE", "CREATE_PROPOSAL": "AGREE", "UPDATE_PROPOSAL": "AGREE", "PUBLISH_PROPOSAL": "AGREE",
                      "RESPOND_PROPOSAL": "AGREE", "WITHDRAW_PROPOSAL": "AGREE", "RESPOND_TERMS": "AGREE", "CREATE_DRAFT": "AGREE",
                      "SUBMIT_MATERIALS": "DELIVER", "REVIEW_DELIVERY": "JUDGE", "CONFIRM_COMPLETION": "JUDGE", "RAISE_CONCERN": "JUDGE",
                      "REQUEST_DATE_CHANGE": "JUDGE", "RUN_CHECKS": "VERIFY", "ISSUE_RESULT_RECORD": "VERIFY"}
_PRIVATE_FIELDS = {"schema": "prooftask.private-content/v1", "commitment": "sd-jwt-disclosure-sha256", "titles": "CLEAR"}
_METHODS = {"EMAIL_CODE", "GOOGLE", "APPLE", "GITHUB", "WORKSPACE_SSO"}


def _request_digest(value):
    return json_digest({"protocol": "prooftask", "type": "buyer-confirmed-request/v1", "value": value})[7:]


def _supplier_authorized_at(workflows, index):
    workflow = workflows[index]
    payload = workflow["payload"]
    if "preAcceptance" not in payload and "preparedFrom" not in payload:
        return None
    opening = workflows[0]
    origin = opening["payload"]["supplierProposal"]
    publisher, pre = origin["publishedBy"], origin["preAcceptance"]
    actor = workflow["actor"]
    published_at = origin["publishedAt"]
    if (opening["workflow_kind"] != "BUYER_COMMIT" or origin["schema"] != "prooftask.supplier-proposal/v1"
            or not is_integer(origin["version"], minimum=1)
            or origin["digest"] != _request_digest({k: v for k, v in origin.items() if k != "digest"})
            or not canonical_time(published_at) or published_at > opening["recorded_at"]
            or pre["statement"] != "ACCEPT_IF_UNCHANGED" or not canonical_time(pre["verifiedAt"]) or pre["verifiedAt"] > published_at
            or actor["bindingMethod"] != "verified_supplier_account" or "execution" in publisher or "attribution" in publisher
            or any(actor[k] != publisher[k] for k in ("id", "organizationId", "tenantId", "role"))
            or not same(actor.get("sessionAuthentication"), publisher.get("sessionAuthentication"))
            or actor["accountBinding"]["verifiedAt"] != pre["verifiedAt"]):
        raise ValueError("ADVANCE_AUTHORIZATION_BINDING_INVALID")
    ref = {"proposalId": origin["proposalId"], "version": origin["version"], "proposalDigest": origin["digest"]}
    expected_binding = "urn:prooftask:proposal-pre-acceptance:%s:%s" % (ref["proposalId"], int(ref["version"]))
    if actor["bindingReference"] != expected_binding or workflows[1]["workflow_kind"] != "SUPPLIER_REPRESENTATIVE":
        raise ValueError("ADVANCE_AUTHORIZATION_BINDING_INVALID")
    if "preAcceptance" in payload:
        if (index != 2 or workflow["workflow_kind"] != "SUPPLIER_RESPONSE" or "preparedFrom" in payload
                or payload["action"] != "ACCEPT" or actor["scope"] != "RESULT_AGREEMENT_ACCEPT"
                or payload["reason"] != pre["reason"] or payload.get("confirmationDigest") != pre.get("confirmationDigest")
                or not same(payload["preAcceptance"], ref) or workflow["recorded_at"] != workflows[1]["recorded_at"]):
            raise ValueError("ADVANCE_AUTHORIZATION_BINDING_INVALID")
    else:
        if (index != 3 or workflow["workflow_kind"] != "SUBMIT" or not same(workflows[2]["payload"].get("preAcceptance"), ref)
                or workflow["recorded_at"] != workflows[2]["recorded_at"]
                or not same(actor, dict(workflows[2]["actor"], scope="DELIVERY_SUBMIT"))):
            raise ValueError("ADVANCE_AUTHORIZATION_BINDING_INVALID")
        prepared = payload["preparedFrom"]
        commitment = _request_digest({"purpose": "prepared-delivery-materials/v1", "proposalId": ref["proposalId"],
                                      "version": ref["version"], "nonce": prepared["nonce"],
                                      "materials": {"summary": payload["summary"], "items": payload["items"]}})
        if prepared["proposalDigest"] != ref["proposalDigest"] or commitment != pre["preparedDeliveryDigest"]:
            raise ValueError("ADVANCE_AUTHORIZATION_BINDING_INVALID")
    return published_at


def check_concern_history(entry, event, record):
    """Bind a product-specific concern in signed history before the common JEP signature check."""
    workflow = event["ext"].get("com.prooftask.workflow")
    if (not isinstance(record["extensions"].get("com.prooftask.snapshot"), dict)
            or "org.humanjudgment.record-binding" in event["ext"] or not isinstance(workflow, dict)
            or workflow.get("workflow_kind") != "WORKFLOW_CONTROL" or not isinstance(workflow.get("payload"), dict)
            or workflow["payload"].get("action") not in {"REPORT_CONCERN", "RESPOND_CONCERN", "CLOSE_CONCERN"}
            or entry["objectId"] != entry["id"] or event["id"] != entry["id"]
            or entry["recordedAt"] != workflow.get("recorded_at")):
        raise ValueError("SESSION_SOURCE_BINDING_INVALID")


def _action_attribution(actor, ref, act=None):
    if "attribution" in actor:
        return {**actor["attribution"], "bindingMethod":"REPORTER", "assurance":"REPORTED_BY_PLATFORM", "evidenceRef":ref}
    session = actor.get("sessionAuthentication", {})
    if actor.get("execution"):
        method, assurance = "DELEGATED_AGENT", "DELEGATION_RECORDED"
    elif actor["bindingMethod"] == "verified_invited_recipient":
        method, assurance = "INVITED_MAILBOX", "MAILBOX_ACCESS_OBSERVED"
    elif session:
        method, assurance = "AUTHENTICATED_SESSION", "SESSION_AUTHENTICATION_OBSERVED"
    elif actor["bindingMethod"] in {"verified_supplier_account", "email_verified_self_declared"}:
        method, assurance = "ACCOUNT_ASSOCIATION", "ACCOUNT_ASSOCIATION_RECORDED"
    else:
        method, assurance = "API_CREDENTIAL", "CREDENTIAL_USE_RECORDED"
    return {"basis":"ISSUER_OBSERVATION","bindingMethod":method,"assurance":assurance,"evidenceRef":ref,
            **({"delegatedAction":{"scope":AGENT_ACTION_SCOPE.get(actor["execution"]["action"], "AGREE"),
                                   "id":"com.prooftask.agent-action." + ("REJECT_DELIVERY" if actor["execution"]["action"] == "REVIEW_DELIVERY" and act == "REJECT" else actor["execution"]["action"])}} if actor.get("execution") else {}),
            **({"sessionMethod":dict(SESSION_METHODS[session["method"]])} if session else {}),
            **({"stepUp":{"category":"PHISHING_RESISTANT"}} if "passkeyVerifiedAt" in session else {})}


def session_observations(record, events, operations=None):
    """Called only after full package verification; returns no partial list on a failed binding."""
    source = record["extensions"].get("com.prooftask.source")
    spec = record["specification"]["extensions"]
    salt = spec.get("com.prooftask.actor-salt")
    agreement = spec.get("com.prooftask.agreement")
    if not isinstance(source, dict) or not isinstance(agreement, dict) or not isinstance(salt, str):
        raise ValueError("NATIVE_SOURCE_REQUIRED")
    sealed = "privateContent" in (agreement.get("trustPolicy") or {})
    if sealed:
        if (agreement["trustPolicy"]["privateContent"] != {"mode": "SEALED", "titles": "CLEAR"}
                or record["extensions"].get(PRIVATE_CONTENT) != _PRIVATE_FIELDS
                or critical_manifest(record) != [{"path": "/", "keys": [PRIVATE_CONTENT]}]):
            raise ValueError("INVALID_PRIVATE_CONTENT_EXTENSION")
    elif PRIVATE_CONTENT in record["extensions"] or critical_manifest(record):
        raise ValueError("INVALID_PRIVATE_CONTENT_EXTENSION")
    digests = [json_digest(event) for event in events]
    if source.get("eventDigests") != digests:
        raise ValueError("SESSION_SOURCE_BINDING_INVALID")
    objects = {obj["eventDigest"]: (collection, obj) for collection in ("agreements", "deliveries", "decisions")
               for obj in record[collection]}
    previous = None
    previous_time = None
    observations = []
    workflows = [event["ext"]["com.prooftask.workflow"] for event in events]
    for index, (digest, event, workflow) in enumerate(zip(digests, events, workflows)):
        actor = workflow["actor"]
        at = workflow["recorded_at"]
        event_id = workflow["workflow_event_id"]
        who = "urn:conformity:actor:" + json_digest({"resultId": record["identity"]["resultId"],
            "partyId": actor["organizationId"], "principal": actor["id"], "salt": salt})[7:]
        if (not isinstance(event_id, str) or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", event_id)
                or workflow["workflow_kind"] not in {"BUYER_COMMIT", "SUPPLIER_REPRESENTATIVE", "SUPPLIER_RESPONSE",
                                                      "SUBMIT", "REVIEW", "WORKFLOW_CONTROL", "DATE_REVISION_REQUEST"}
                or workflow["judgment_scope"] != "buyer_confirmed_delivery" or event["verb"] != "J"
                or workflow["task_id"] != agreement["taskId"] or workflow["agreement_digest"] != source["agreementDigest"]
                or workflow["previous_event_hash"] != previous or event["id"] != "urn:uuid:" + event_id
                or not canonical_time(at) or at > record["issuance"]["issuedAt"] or epoch_ms(at) // 1000 != event["when"]
                or (previous_time is not None and at < previous_time) or event["who"] != who):
            raise ValueError("SESSION_SOURCE_BINDING_INVALID")
        previous, previous_time = digest, at
        kind, action = workflow["workflow_kind"], workflow["payload"].get("action")
        collection, obj = objects.get(digest, (None, None))
        expected = {"BUYER_COMMIT": "agreements", "REVIEW": "decisions", "SUBMIT": "deliveries"}.get(kind)
        if kind == "SUPPLIER_RESPONSE" and action == "ACCEPT":
            expected = "agreements"
        if collection != expected:
            raise ValueError("SESSION_SOURCE_BINDING_INVALID")
        if obj is not None:
            signed = obj["actor"]
            if spec.get("com.prooftask.record-revision") in (2, 3) and not same(signed.get("attribution"), _action_attribution(actor, event["id"], action)):
                raise ValueError("SESSION_SOURCE_BINDING_INVALID")
            if (signed["id"] != who or not same(signed["extensions"].get("com.prooftask.actor"), actor)
                    or obj["recordedAt"] != at or (collection == "decisions" and obj["action"] != action)
                    or (collection == "agreements" and obj["party"] != ("SECOND_PARTY" if kind == "BUYER_COMMIT" else "FIRST_PARTY"))):
                raise ValueError("SESSION_SOURCE_BINDING_INVALID")
        supplier_authorized_at = _supplier_authorized_at(workflows, index)
        if operations is not None and spec.get("com.prooftask.record-revision") in (2, 3):
            claim = _action_attribution(actor, event["id"], action)
            session = actor.get("sessionAuthentication", {})
            parties = {agreement["buyer"]["id"]: "BUYER", agreement["provider"]["id"]: "SUPPLIER"}
            party = parties.get(actor["organizationId"])
            operations.append({**({"party": party} if party else {}), "eventId":event_id,"actorId":who,"kind":kind,"declaredBy":claim.get("reporter",record["identity"]["issuer"]),
                               "recordedAt":at,"eventDigest":digest,**claim,
                               **{k:session[k] for k in ("authenticatedAt","passkeyVerifiedAt") if k in session},
                               **({"supplierAuthorizedAt":supplier_authorized_at} if supplier_authorized_at else {})})
        if "sessionAuthentication" not in actor:
            continue
        observation = actor["sessionAuthentication"]
        session_limit = supplier_authorized_at or at
        if (not isinstance(observation, dict) or set(observation) - {"method", "authenticatedAt", "passkeyVerifiedAt"}
                or observation.get("method") not in _METHODS or "execution" in actor or "attribution" in actor
                or actor.get("bindingMethod") == "platform_reporter_assertion"
                or not canonical_time(observation.get("authenticatedAt")) or observation["authenticatedAt"] > session_limit):
            raise ValueError("INVALID_SESSION_AUTHENTICATION")
        if "passkeyVerifiedAt" in observation:
            second = observation["passkeyVerifiedAt"]
            if not canonical_time(second) or not observation["authenticatedAt"] <= second <= session_limit:
                raise ValueError("INVALID_SESSION_AUTHENTICATION")
        observations.append({"eventId": event_id, "actorId": actor["id"], "kind": workflow["workflow_kind"],
                             "recordedAt": at, **({"supplierAuthorizedAt": supplier_authorized_at} if supplier_authorized_at else {}),
                             **({"action": action} if isinstance(action, str) else {}), **observation})
    return observations
