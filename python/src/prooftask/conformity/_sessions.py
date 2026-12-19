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


_CHECKS = ("REGISTRATION", "PERSON_IDENTITY", "DOMAIN_CONTROL", "REPRESENTATION")
_RESTRICTED = {
    "registration": ("REGISTRATION", ("INDEPENDENT", "ACTIVE_MATCH")),
    "representation": ("REPRESENTATION", ("INDEPENDENT",)),
    "personIdentity": ("PERSON_IDENTITY", ("WORKSPACE", "PLATFORM", "WALLET", "SIGNING_PROVIDER", "MANUAL_REVIEW")),
}


def _enhanced(policy):
    if not isinstance(policy, dict):
        return False
    parties = policy.get("parties", {})
    extras = list(parties.values()) if isinstance(parties, dict) else []
    return any(isinstance(p, dict) and "evidencePolicy" in p for p in [policy.get("buyer"), policy.get("provider"), *extras])


def _validate_party_policy(party, buyer):
    if (not isinstance(party, dict) or set(party) - {"checks", "humanRequired", "evidencePolicy"}
            or not isinstance(party.get("humanRequired"), bool) or not isinstance(party.get("checks"), list)
            or party["checks"] != [check for check in _CHECKS if check in party["checks"]]):
        raise ValueError("SUBJECT_REQUIREMENTS_INVALID")
    if "evidencePolicy" not in party:
        return
    rule = party["evidencePolicy"]
    if (not isinstance(rule, dict) or not rule or set(rule) - {*_RESTRICTED, "verifyRejection", "sources"}
            or ("verifyRejection" in rule and (not buyer or not party["checks"] or rule["verifyRejection"] is not True))
            or any(key in rule and (check not in party["checks"] or rule[key] not in values)
                   for key, (check, values) in _RESTRICTED.items())):
        raise ValueError("SUBJECT_REQUIREMENTS_INVALID")
    if "sources" in rule:
        groups = rule["sources"]
        if not isinstance(groups, list) or not 1 <= len(groups) <= 3:
            raise ValueError("SUBJECT_REQUIREMENTS_INVALID")
        last = -1
        for group in groups:
            if (not isinstance(group, dict) or set(group) - {"check", "anyOf", "maxAgeSeconds", "jurisdiction", "matchName"}
                    or group.get("check") not in party["checks"] or group["check"] == "DOMAIN_CONTROL"
                    or _CHECKS.index(group["check"]) <= last
                    or any(key in rule and group["check"] == check for key, (check, _) in _RESTRICTED.items())
                    or not is_integer(group.get("maxAgeSeconds"), 60, 86400)
                    or ("matchName" in group and (group["matchName"] is not True or group["check"] != "PERSON_IDENTITY"))
                    or ("jurisdiction" in group and (not isinstance(group["jurisdiction"], str)
                                                     or not re.fullmatch("[A-Z]{2}", group["jurisdiction"])))):
                raise ValueError("SUBJECT_REQUIREMENTS_INVALID")
            last = _CHECKS.index(group["check"])
            choices = group.get("anyOf")
            if (not isinstance(choices, list) or not 1 <= len(choices) <= 8
                    or any(not isinstance(item, str) or not re.fullmatch("[a-z][a-z0-9.-]{2,63}", item) for item in choices)
                    or sorted(set(choices)) != choices):
                raise ValueError("SUBJECT_REQUIREMENTS_INVALID")


def _source_proofs(decision, party, groups, at):
    proofs = decision["sourceProofs"]
    if not canonical_time(at) or not isinstance(proofs, list) or len(proofs) != len(groups):
        raise ValueError("SUBJECT_DECISION_BINDING_INVALID")
    for group, proof in zip(groups, proofs):
        claim = decision["evidenceIds"][party["checks"].index(group["check"])]
        if (not isinstance(proof, dict) or set(proof) != {"check", "source", "claimId", "checkedAt", "validUntil", "digest"}
                or proof["check"] != group["check"] or proof["source"] not in group["anyOf"]
                or not claim.startswith("claim_") or proof["claimId"] != claim
                or not isinstance(proof["digest"], str) or not re.fullmatch("[a-f0-9]{64}", proof["digest"])
                or not canonical_time(proof["checkedAt"]) or not canonical_time(proof["validUntil"])
                or not proof["checkedAt"] <= at < proof["validUntil"]
                or epoch_ms(at) - epoch_ms(proof["checkedAt"]) >= group["maxAgeSeconds"] * 1000):
            raise ValueError("SUBJECT_DECISION_BINDING_INVALID")


def _check_subject_decision(actor, party, at):
    decision = actor.get("subjectDecision")
    rule = party.get("evidencePolicy")
    groups = (rule or {}).get("sources")
    purpose = "AGREEMENT_NAMED_SOURCES_V1" if groups else "AGREEMENT_EVIDENCE_POLICY_V1"
    bound = {"purpose": purpose, "requirements": party} if rule else party
    keys = {"schema", "basis", "policyDigest", "evidenceIds"}
    if groups:
        keys.add("sourceProofs")
    direct = {check for key, (check, _) in _RESTRICTED.items() if rule and key in rule}
    if (not isinstance(decision, dict) or set(decision) != keys
            or decision["schema"] != "prooftask.recorded-subject-decision/v1" or decision["basis"] != "RECORDER_CHECKED"
            or decision["policyDigest"] != _request_digest(bound) or (party["humanRequired"] and "execution" in actor)):
        raise ValueError("SUBJECT_DECISION_BINDING_INVALID")
    ids = decision["evidenceIds"]
    if (not isinstance(ids, list) or len(ids) != len(party["checks"])
            or any(not isinstance(i, str) or not re.fullmatch(r"(claim|mandate|attestation)_[a-f0-9-]{36}", i)
                   or (check in direct and not i.startswith("claim_")) for i, check in zip(ids, party["checks"]))
            or len(ids) != len(set(ids))):
        raise ValueError("SUBJECT_DECISION_BINDING_INVALID")
    if groups:
        _source_proofs(decision, party, groups, at)


def _subject_decisions(agreement, workflows):
    """Authenticate the recorder's evidence references. This does not re-check private identity documents."""
    policy = agreement.get("subjectRequirements")
    copy = agreement.get("policyResource", {}).get("subjectRequirements")

    def has_proofs(workflow):
        decision = workflow["actor"].get("subjectDecision")
        return isinstance(decision, dict) and "sourceProofs" in decision

    opening = workflows[0] if workflows else {}
    origin = opening.get("payload", {}).get("supplierProposal")
    publisher = origin.get("publishedBy") if isinstance(origin, dict) else None
    published_decision = publisher.get("subjectDecision") if isinstance(publisher, dict) else None
    named_publication = isinstance(published_decision, dict) and "sourceProofs" in published_decision
    if not (_enhanced(policy) or _enhanced(copy)):
        if named_publication or any(has_proofs(w) for w in workflows):
            raise ValueError("SUBJECT_DECISION_BINDING_INVALID")
        return  # Earlier agreements retain their original session inspection.
    if (not isinstance(policy, dict) or not same(policy, copy) or policy.get("schema") != "prooftask.subject-requirements/v1"
            or set(policy) - {"schema", "buyer", "provider", "parties"}):
        raise ValueError("SUBJECT_REQUIREMENTS_INVALID")
    extras = {party["id"] for party in agreement.get("parties", [])}
    participants = policy.get("parties", {})
    if "parties" in policy and (not isinstance(participants, dict) or not 1 <= len(participants) <= 18
                                or any(not re.fullmatch("[a-z][a-z0-9-]{0,23}", ref)
                                       or "party_" + ref not in extras for ref in participants)):
        raise ValueError("SUBJECT_REQUIREMENTS_INVALID")
    _validate_party_policy(policy.get("buyer"), True)
    _validate_party_policy(policy.get("provider"), False)
    for party in participants.values():
        _validate_party_policy(party, False)
    if origin is not None and policy["provider"].get("evidencePolicy", {}).get("sources"):
        if (not isinstance(origin, dict) or not isinstance(publisher, dict) or "preAcceptance" in origin
                or origin.get("schema") != "prooftask.supplier-proposal/v1"
                or origin.get("digest") != _request_digest({k: v for k, v in origin.items() if k != "digest"})
                or not same(origin.get("terms", {}).get("subjectRequirements"), policy)
                or publisher.get("organizationId") != agreement["provider"]["id"]
                or publisher.get("organizationId") != origin.get("providerOrganizationId")
                or publisher.get("tenantId") != origin.get("providerTenantId")
                or publisher.get("scope") != "RESULT_AGREEMENT_SEND"
                or not canonical_time(origin.get("publishedAt")) or origin["publishedAt"] > opening["recorded_at"]):
            raise ValueError("SUBJECT_DECISION_BINDING_INVALID")
        _check_subject_decision(publisher, policy["provider"], origin["publishedAt"])
    elif named_publication:
        raise ValueError("SUBJECT_DECISION_BINDING_INVALID")
    for workflow in workflows:
        actor, kind, action = workflow["actor"], workflow["workflow_kind"], workflow["payload"].get("action")
        organization = actor["organizationId"]
        extra = organization in extras
        if not (kind in {"BUYER_COMMIT", "SUBMIT"} or (kind in {"SUPPLIER_RESPONSE", "REVIEW"} and action == "ACCEPT")
                or (not extra and kind == "REVIEW" and action == "REJECT"
                    and policy["buyer"].get("evidencePolicy", {}).get("verifyRejection"))):
            if has_proofs(workflow):
                raise ValueError("SUBJECT_DECISION_BINDING_INVALID")
            continue
        if extra:
            party = participants.get(organization[6:])
            if not party:
                if has_proofs(workflow):
                    raise ValueError("SUBJECT_DECISION_BINDING_INVALID")
                continue
        else:
            role = "provider" if kind in {"SUPPLIER_RESPONSE", "SUBMIT"} else "buyer"
            if organization != agreement[role]["id"]:
                raise ValueError("SUBJECT_DECISION_BINDING_INVALID")
            party = policy[role]
        _check_subject_decision(actor, party, workflow.get("recorded_at"))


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
    _subject_decisions(agreement, workflows)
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
