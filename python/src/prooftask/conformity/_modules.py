"""Record modules (the "Modules" section of the record text), read independently of the JavaScript verifier.

A record of the version with modules declares the modules it uses in its always-visible `modules` member. A member of an undeclared module is
invalid; a declared module this verifier does not implement is newer than this verifier when it lies in the neutral
module namespace, and an unsupported critical feature otherwise."""
import re

MODULE_NAMESPACE = "https://humanjudgment.org/ns/conformity-module/"
MODULES = {name: MODULE_NAMESPACE + name + "/1" for name in
           ("anchoring", "attribution", "delegation", "issues", "jurisdiction", "language", "signing", "standing")}
KNOWN = frozenset(MODULES.values())
MAX_MODULES = 16
NEWER_THAN_VERIFIER = "RECORD_NEWER_THAN_VERIFIER"
NEUTRAL_EXTENSION_NAMESPACE = "org.humanjudgment."
STANDING_LIMITATIONS = ("NO_DECISION_NOT_ACCEPTANCE", "DECISION_WITHDRAWN", "DECISION_CONTESTED_BY_FIRST_PARTY",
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
    if "signingRequirements" in spec or any("partySignatures" in o for o in objects):
        used.add(MODULES["signing"])
    if "noDecision" in r or "contests" in r or any(code in STANDING_LIMITATIONS for code in _arr(r.get("limitations"))):
        used.add(MODULES["standing"])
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
