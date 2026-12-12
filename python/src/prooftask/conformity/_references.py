# SPDX-License-Identifier: Apache-2.0
"""S41 typed references (the references module) and S31 data location (the core data-location members); the same rules
as the TypeScript reference verifier.

A verifier never fetches a referenced record. The relying party may supply referenced records; each reference is reported
as REFERENCE_VERIFIED, NOT_SUPPLIED or MISMATCH, and never changes the verdict for the referring record."""
import hashlib
import re

REFERENCED_RECORD_MISMATCH = "REFERENCED_RECORD_MISMATCH"
DATA_LOCATION_MISMATCH = "DATA_LOCATION_STATED_MISMATCH"
EU_MEMBERS = ("AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GR", "HR", "HU", "IE", "IT", "LT", "LU", "LV", "MT",
              "NL", "PL", "PT", "RO", "SE", "SI", "SK")
REGION_GROUPS = {"EU": EU_MEMBERS, "EEA": EU_MEMBERS + ("IS", "LI", "NO")}
_SCOPE = re.compile(r"^#/(deliveries|decisions)/([^/]+)(?:/criteria/([^/]+))?$")
_BAD_ESCAPE = re.compile(r"~[^01]|~$")
_SPEC_DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")


def _token(text):
    if _BAD_ESCAPE.search(text):
        return None
    return text.replace("~1", "/").replace("~0", "~")


def parse_scope(scope):
    """The parts of a scope address as a dict, or None when it is not one of the three forms."""
    m = _SCOPE.fullmatch(scope) if isinstance(scope, str) else None
    if m is None or (m.group(1) == "deliveries" and m.group(3) is not None):
        return None
    ident = _token(m.group(2))
    criterion = None if m.group(3) is None else _token(m.group(3))
    if not ident or (m.group(3) is not None and not criterion):
        return None
    if m.group(1) == "deliveries":
        return {"deliveryId": ident}
    return {"decisionId": ident, **({"criterionId": criterion} if criterion is not None else {})}


def check_references(record, demand):
    """Unique ids, each (relation, kind, digest) once, a scope only on a RECORD target and in one of the forms."""
    spec = record.get("specification") if isinstance(record.get("specification"), dict) else {}
    references = spec.get("references")
    if references is None:
        return
    ids, keys = set(), set()
    for r in references:
        key = (r["relation"], r["target"]["kind"], r["target"]["digest"]["value"])
        demand(r["id"] not in ids and key not in keys
               and ("scope" not in r or (r["target"]["kind"] == "RECORD" and parse_scope(r["scope"]) is not None)), "INVALID_REFERENCES")
        ids.add(r["id"])
        keys.add(key)


def supplied_record(presentation, verdict, parse_presentation, b64url_decode, parse_bytes, resolve_disclosures):
    """The facts of one supplied referenced record, or None when it is not a readable record presentation."""
    try:
        jwt, disclosures, _jws = parse_presentation(presentation)
        payload = parse_bytes(b64url_decode(jwt.split(".")[1]))
        record, _disclosed, _total, missing = resolve_disclosures(payload, disclosures)
        identity = record.get("identity")
        spec = record.get("specification", {}).get("reference") if isinstance(record.get("specification"), dict) else None
        if not isinstance(identity, dict) or not isinstance(identity.get("resultId"), str) or not isinstance(identity.get("issuer"), str) \
                or not isinstance(spec, dict) or not isinstance(spec.get("id"), str) or not isinstance(spec.get("digest"), str) \
                or not _SPEC_DIGEST.match(spec["digest"]):
            return None
        return {"digest": hashlib.sha256(jwt.encode("ascii")).hexdigest(), "resultId": identity["resultId"], "issuer": identity["issuer"],
                "specificationId": spec["id"], "specificationDigest": spec["digest"][7:], "verdict": verdict, "partial": bool(missing),
                "record": record}
    except Exception:  # an unreadable supplied record is ignored, as in the TypeScript verifier
        return None


def _resolve_scope(scope, target):
    parts = parse_scope(scope)
    record = target["record"]

    def rows(name):
        value = record.get(name)
        return value if isinstance(value, list) else []

    def ref_id(row):
        return row.get("reference", {}).get("id") if isinstance(row, dict) and isinstance(row.get("reference"), dict) else None

    if "deliveryId" in parts:
        return any(ref_id(d) == parts["deliveryId"] for d in rows("deliveries"))
    decision = next((d for d in rows("decisions") if ref_id(d) == parts["decisionId"]), None)
    if decision is None:
        return False
    if "criterionId" not in parts:
        return True
    criteria = decision.get("criteria") if isinstance(decision.get("criteria"), list) else []
    if any(isinstance(c, dict) and c.get("criterionId") == parts["criterionId"] for c in criteria):
        return True
    return "CONCEALED" if target["partial"] else False


def reference_report(references, supplied):
    """(Report 1.3 `references`, reasons): one entry per reference in record order; REFERENCED_RECORD_MISMATCH when any mismatches."""
    entries = []
    for r in references:
        target = r["target"]
        base = {"id": r["id"], "relation": r["relation"], "kind": target["kind"]}

        def digest_of(s):
            return s["digest"] if target["kind"] == "RECORD" else s["specificationDigest"]

        def id_of(s):
            return s["resultId"] if target["kind"] == "RECORD" else s["specificationId"]

        candidates = [s for s in supplied if digest_of(s) == target["digest"]["value"] or id_of(s) == target["id"]]
        if not candidates:
            entries.append(dict(base, result="NOT_SUPPLIED"))
            continue
        chosen = next((s for s in candidates if digest_of(s) == target["digest"]["value"]), candidates[0])
        bound = digest_of(chosen) == target["digest"]["value"] and id_of(chosen) == target["id"] \
            and ("issuer" not in target or chosen["issuer"] == target["issuer"])
        if "scope" not in r:
            entries.append(dict(base, result="REFERENCE_VERIFIED" if bound else "MISMATCH", targetVerdict=chosen["verdict"]))
            continue
        scope = _resolve_scope(r["scope"], chosen)
        entries.append(dict(base, result="REFERENCE_VERIFIED" if bound and scope is not False else "MISMATCH",
                            targetVerdict=chosen["verdict"], scopeResolved=scope is True))
    return entries, ([REFERENCED_RECORD_MISMATCH] if any(e["result"] == "MISMATCH" for e in entries) else [])


def region_within(country, regions):
    return any(r == country or country in REGION_GROUPS.get(r, ()) for r in regions)


def data_location_report(record):
    """(Report 1.3 member dict, reasons) for a record that states the agreed regions or the issuance regions."""
    spec = record.get("specification") if isinstance(record.get("specification"), dict) else {}
    location = spec.get("dataLocation")
    regions = location["issuerCopy"]["regions"] if isinstance(location, dict) else None
    issuance = record.get("issuance") if isinstance(record.get("issuance"), dict) else {}
    recorder, storage = issuance.get("recorderRegion"), issuance.get("storageRegion")
    if regions is None and recorder is None and storage is None:
        return {}, []
    member = {}
    if regions:
        member["regions"] = list(regions)
    if recorder:
        member["recorderRegion"] = recorder
    if storage:
        member["storageRegion"] = storage
    mismatch = bool(regions) and bool(storage) and not region_within(storage, regions)
    return {"dataLocation": member}, ([DATA_LOCATION_MISMATCH] if mismatch else [])
