"""Record modules (the "Modules" section of the record text), read independently of the JavaScript verifier.

A record of the version with modules declares the modules it uses in its always-visible `modules` member. A member of an undeclared module is
invalid; a declared module this verifier does not implement is newer than this verifier when it lies in the neutral
module namespace, and an unsupported critical feature otherwise."""
import re

MODULE_NAMESPACE = "https://humanjudgment.org/ns/conformity-module/"
MODULES = {name: MODULE_NAMESPACE + name + "/1" for name in
           ("agent-decision", "agent-signature", "anchoring", "attribution", "delegation", "device-signature", "invited-concern", "invited-revision", "invited-statements", "invited-termination", "issues", "jurisdiction", "language", "obligations", "participation", "proposal-terms", "references", "signing",
            "representation", "standing", "timing")}
KNOWN = frozenset(MODULES.values())
MAX_MODULES = 16
# The date of the last change to what this verifier accepts; the JavaScript verifier names the same date.
# `python -m prooftask.conformity --version` prints it; compare with verifier.rules in the issuer's trust bundle.
VERIFIER_ID = "prooftask-conformity-verifier/v1"
VERIFIER_RULES = "2027-01-02"
NEWER_THAN_VERIFIER = "RECORD_NEWER_THAN_VERIFIER"
NEUTRAL_EXTENSION_NAMESPACE = "org.humanjudgment."
STANDING_LIMITATIONS = ("NO_DECISION_NOT_ACCEPTANCE", "NON_DELIVERY_NOT_FAULT", "TERMINATION_NOTICE_NOT_ADJUDICATED", "DECISION_AFTER_REVIEW_DEADLINE", "ACCEPTED_WITHOUT_FILE_MATCH", "DECISION_WITHDRAWN", "DECISION_CONTESTED_BY_FIRST_PARTY",
                        "DECISION_CONTESTED_BY_SECOND_PARTY")
_ABSOLUTE_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:\S+\Z", re.ASCII)


def _obj(value):
    return value if isinstance(value, dict) else {}


def _arr(value):
    return value if isinstance(value, list) else []


def check_declared(record, versioned, demand):
    """Envelope step, before the shape check. `versioned`: the record declares the version that has modules."""
    r = _obj(record)
    if not versioned or not isinstance(r.get("modules"), list):
        return
    modules = r["modules"]
    demand(len(modules) <= MAX_MODULES and all(
        isinstance(m, str) and len(m) <= 256 and _ABSOLUTE_URI.match(m) is not None for m in modules)
        and all(_utf16(modules[i - 1]) < _utf16(modules[i]) for i in range(1, len(modules))), "INVALID_MODULES")
    for m in modules:
        if m not in KNOWN:
            demand(False, NEWER_THAN_VERIFIER if m.startswith(MODULE_NAMESPACE) else "UNSUPPORTED_CRITICAL_EXTENSION")


def _utf16(text):
    return text.encode("utf-16-be")


def used_modules(record):
    r = _obj(record)
    spec = _obj(r.get("specification"))
    objects = [_obj(o) for o in _arr(r.get("agreements")) + _arr(r.get("deliveries")) + _arr(r.get("decisions"))]
    used = set()
    if "anchoringPolicy" in spec:
        used.add(MODULES["anchoring"])
    if any("attribution" in _obj(o.get("actor")) for o in objects):
        used.add(MODULES["attribution"])
    if "actorRequirements" in spec or any(_obj(o.get("actor")).get("delegation") is not None for o in objects):
        used.add(MODULES["delegation"])
    if any(_obj(c).get("verdict") == "MET_WITH_ISSUES" or "issues" in _obj(c) for o in objects for c in _arr(o.get("criteria"))):
        used.add(MODULES["issues"])
    if "legalContext" in spec:
        used.add(MODULES["jurisdiction"])
    if "languageVersions" in spec:
        used.add(MODULES["language"])
    # S40: the party list with sides and functions, its participation rule, and acts naming parties by id.
    issues = [_obj(i) for o in objects for c in _arr(o.get("criteria")) for i in _arr(_obj(c).get("issues"))]
    signing = [_obj(x) for x in _arr(spec.get("signingRequirements")) + [s for o in objects for s in _arr(o.get("partySignatures"))]]
    if "participation" in spec or any("side" in _obj(p) or "function" in _obj(p) for p in _arr(spec.get("parties"))) \
            or any("responsibleParties" in i for i in issues) or any("partyId" in x for x in signing):
        used.add(MODULES["participation"])
    # S42: obligations, the obligation each delivery and decision names, and the derived obligation states.
    if "obligations" in spec or "obligationStates" in r or "obligation" in _obj(r.get("nonDelivery")) or any("obligation" in o for o in objects):
        used.add(MODULES["obligations"])
    # S41: typed references to other records and specifications.
    if "references" in spec:
        used.add(MODULES["references"])
    if "signingRequirements" in spec or any("partySignatures" in o for o in objects):
        used.add(MODULES["signing"])
    if "noDecision" in r or "nonDelivery" in r or "supersedes" in r or "standingProof" in r or "withdrawals" in r or "status" in r or "terminationNotices" in r or "contests" in r or any("afterReviewDeadline" in o or "acceptedWithoutFileMatch" in o for o in _arr(r.get("decisions")) if isinstance(o, dict)) or "fileMatchBeforeAcceptance" in spec or any(code in STANDING_LIMITATIONS for code in _arr(r.get("limitations"))):
        used.add(MODULES["standing"])
    if any("afterDeliveryDeadline" in d for d in (r.get("deliveries") or []) if isinstance(d, dict)):
        used.add(MODULES["timing"])
    if spec.get("agentDecisions") is not None:
        used.add(MODULES["agent-decision"])
    if any("agentSignature" in o for o in objects):
        used.add(MODULES["agent-signature"])
    if any("deviceSignature" in o for o in objects):
        used.add(MODULES["device-signature"])
    return sorted(used, key=_utf16)


def check_members(record, versioned, demand):
    """After the shape check: every module whose member is present is declared."""
    r = _obj(record)
    if not versioned:
        return
    declared = set(_arr(r.get("modules")))
    for m in used_modules(r):
        demand(m in declared, "INVALID_MODULE_UNDECLARED")


def unsupported_critical(versioned, name):
    return NEWER_THAN_VERIFIER if versioned and name.startswith(NEUTRAL_EXTENSION_NAMESPACE) else "UNSUPPORTED_CRITICAL_EXTENSION"


# The extension registry of this revision (standards/conformity-extensions-1.3.json; a test keeps the two equal): the names a
# record may use and whether it may mark them critical. The candidate file itself is not shipped with this package.
CRITICAL_ALLOWED = {"com.prooftask.private-content": True, "org.humanjudgment.accreditation": False, "org.humanjudgment.condition": False,
                    "org.humanjudgment.judgment-window": False, "org.humanjudgment.party-signature": False,
                    "org.humanjudgment.time-anchor": False, "org.humanjudgment.upstream": False}


def critical_extension_error(versioned, name, handled):
    """S14 (TypeScript: criticalExtensionError): the reason a critical extension is refused, or None."""
    if versioned:
        allowed = CRITICAL_ALLOWED.get(name)
        if allowed is None:
            return NEWER_THAN_VERIFIER if name.startswith(NEUTRAL_EXTENSION_NAMESPACE) else "INVALID_EXTENSION_SLOT"
        if not allowed:
            return "INVALID_EXTENSION_SLOT"
    return None if handled else unsupported_critical(versioned, name)
