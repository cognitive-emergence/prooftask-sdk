"""S45 and S19: the standing of a record after it was issued (the same rules as the TypeScript reference verifier; texts
standards/conformity-status-log-1.3.md and standards/conformity-status-lists-1.3.md). A correction is a later record that
names the earlier one in `supersedes`; the issuer's append-only, hash-chained status log names records by digest only. A
Token Status List re-encodes the same standing. Supplying either never changes the record's own verdict."""
import hashlib
import math
import re
import zlib

from ._json import canonical, canonical_bytes, is_integer, same

LOG_SCHEMA = "https://humanjudgment.org/ns/conformity-status-log/1.3"
HEAD_TYP = "conformity-status-log+jwt"
LIST_TYP = "statuslist+jwt"
STANDINGS = ("SUPERSEDED", "CORRECTED", "CONTESTED", "CONTEST_CLOSED", "CONFIRMATION_WITHDRAWN")
MAX_ENTRIES = 1000000
MAX_COPIES = 16
STATUS_KEY_PREFIX = "status-launch-"
RECORD_KEY_PREFIX = "record-launch-"
MAX_AGE_SECONDS = 3600
_ROOT = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_LIST_BYTES = 16 * 1024 * 1024
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_URI = re.compile(r"[a-z][a-z0-9+.-]*:[^\s]+\Z")
_LIMITATIONS = {"SUPERSEDED": "RECORD_SUPERSEDED", "CORRECTED": "SUPERSEDED_BY_ISSUER_CORRECTION",
                "CONFIRMATION_WITHDRAWN": "RECORD_CONFIRMATION_WITHDRAWN", "NOT_CURRENT": "RECORD_NOT_CURRENT"}


class _Bad(Exception):
    def __init__(self, code="STATUS_LOG_INVALID"):
        super().__init__(code)
        self.code = code


def entry_digest(entry):
    return "sha256:" + hashlib.sha256(canonical_bytes(entry)).hexdigest()


def _exact(value, required, optional=()):
    return isinstance(value, dict) and all(k in value for k in required) and all(k in required or k in optional for k in value)


def _valid_checkpoint(payload):
    if "checkpoint" not in payload:
        return True
    c = payload["checkpoint"]
    return (_exact(c, ("partition", "revision", "root", "previous"))
            and is_integer(c["partition"], 1, 999999) and is_integer(c["revision"], 1)
            and isinstance(c["root"], str) and _ROOT.match(c["root"]) is not None
            and (c["previous"] is None if c["revision"] == 1 else
                 isinstance(c["previous"], str) and _ROOT.match(c["previous"]) is not None))


def _fresh(as_of, checked_at, canonical_time, epoch_ms, ttl=MAX_AGE_SECONDS, exp=None):
    # Legacy offline reports without a clock describe only the authenticated as-of instant.
    if checked_at is None:
        return True
    if not canonical_time(checked_at):
        return False
    now = epoch_ms(checked_at)
    return 0 <= now - epoch_ms(as_of) < min(ttl, MAX_AGE_SECONDS) * 1000 and (exp is None or now < exp * 1000)


def _matches_scope(proof, checkpoint, checked_at):
    if proof is None:
        return checkpoint is None
    return checkpoint is not None and checkpoint["partition"] == proof["partition"] and checked_at is not None


def _entry_shape(e):
    if e.get("standing") not in STANDINGS or not isinstance(e.get("record"), str) or not _HEX.match(e["record"]):
        return False
    if e["standing"] in ("SUPERSEDED", "CORRECTED"):
        allowed = ("ISSUER_CORRECTION",) if e["standing"] == "CORRECTED" else ("LATER_DECISION", "AGREEMENT_REVISED", "WITHDRAWN_CONFIRMATION")
        return isinstance(e.get("by"), str) and _HEX.match(e["by"]) is not None and e["by"] != e["record"] and e.get("reason") in allowed
    return "by" not in e and "reason" not in e


def _read_copy(log, verify_jwt, canonical_time):
    if not (_exact(log, ("schema", "issuer", "entries", "head")) and log["schema"] == LOG_SCHEMA and isinstance(log["issuer"], str)
            and _URI.match(log["issuer"]) and len(log["issuer"]) <= 4096 and isinstance(log["entries"], list)
            and len(log["entries"]) <= MAX_ENTRIES and isinstance(log["head"], str)):
        raise _Bad()
    previous = None
    for index, e in enumerate(log["entries"]):
        if not (_exact(e, ("seq", "at", "record", "standing"), ("by", "reason", "prev")) and e["seq"] == index + 1 and not isinstance(e["seq"], bool)
                and canonical_time(e["at"]) and (previous is None or e["at"] >= previous["at"]) and _entry_shape(e)
                and (("prev" not in e) if index == 0 else e.get("prev") == entry_digest(previous))):
            raise _Bad()
        previous = e
    try:
        header, payload = verify_jwt(log["head"])
    except Exception:
        raise _Bad()
    if not (header.get("typ") == HEAD_TYP and _exact(payload, ("iss", "iat", "seq", "at", "hash"), ("checkpoint",))
            and _valid_checkpoint(payload) and payload["iss"] == log["issuer"]
            and payload["seq"] == len(log["entries"]) and not isinstance(payload["seq"], bool) and canonical_time(payload["at"])
            and (previous is None or payload["at"] >= previous["at"]) and payload["hash"] == (entry_digest(previous) if previous else None)):
        raise _Bad()
    return log, payload["at"], payload["iat"], payload.get("checkpoint")


def read_log(value, verify_jwt, canonical_time, epoch_ms):
    copies = value if isinstance(value, list) else [value]
    if not copies or len(copies) > MAX_COPIES:
        raise _Bad()
    read = []
    for copy in copies:
        log, at, iat, checkpoint = _read_copy(copy, verify_jwt, canonical_time)
        if iat * 1000 != epoch_ms(at):
            raise _Bad()
        read.append((log, at, checkpoint))
    if len({log["issuer"] for log, _, _ in read}) != 1:
        raise _Bad()
    if len({cp["partition"] if cp else None for _, _, cp in read}) != 1:
        raise _Bad("STATUS_LOG_FORK")
    # Compare checkpoints by signed revision, not mirror order or wall clock.
    if read[0][2] is not None:
        read.sort(key=lambda r: (r[2]["revision"], r[1]))
        for (older, _, a), (newer, _, b) in zip(read, read[1:]):
            if (len(older["entries"]) > len(newer["entries"])
                    or (a["revision"] == b["revision"] and (a != b or len(older["entries"]) != len(newer["entries"])))
                    or (a["revision"] + 1 == b["revision"] and a["root"] != b["previous"])):
                raise _Bad("STATUS_LOG_FORK")
        chosen = read[-1]
    else:
        chosen = max(read, key=lambda r: (len(r[0]["entries"]), r[1]))
    for log, _, _ in read:
        if any(canonical(e) != canonical(chosen[0]["entries"][i]) for i, e in enumerate(log["entries"])):
            raise _Bad("STATUS_LOG_FORK")
    superseded, withdrawn, contested = set(), set(), set()
    for e in chosen[0]["entries"]:
        r = e["record"]
        if e["standing"] in ("SUPERSEDED", "CORRECTED"):
            if r in superseded:
                raise _Bad("STATUS_LOG_CONFLICT")
            superseded.add(r)
        elif e["standing"] == "CONFIRMATION_WITHDRAWN":
            if r in withdrawn:
                raise _Bad("STATUS_LOG_CONFLICT")
            withdrawn.add(r)
        elif e["standing"] == "CONTESTED":
            if r in contested:
                raise _Bad("STATUS_LOG_CONFLICT")
            contested.add(r)
        else:
            if r not in contested:
                raise _Bad("STATUS_LOG_CONFLICT")
            contested.discard(r)
    return chosen


def read_list(token, verify_jwt, b64url_decode):
    if not isinstance(token, str) or len(token) > 24 * 1024 * 1024:
        raise _Bad("STATUS_LIST_INVALID")
    try:
        header, payload = verify_jwt(token.strip())
    except Exception:
        raise _Bad("STATUS_LIST_INVALID")
    lst = payload.get("status_list")
    ttl, exp = payload.get("ttl"), payload.get("exp")
    if not (header.get("typ") == LIST_TYP and _exact(payload, ("iss", "iat", "sub", "status_list"), ("ttl", "exp", "checkpoint"))
            and _valid_checkpoint(payload) and isinstance(payload["sub"], str)
            and ("checkpoint" not in payload or payload["sub"] == payload["iss"] + "/statuslists/" + str(int(payload["checkpoint"]["partition"])))
            and _exact(lst, ("bits", "lst")) and lst["bits"] in (1, 2, 4, 8) and not isinstance(lst["bits"], bool) and isinstance(lst["lst"], str)
            and ("ttl" not in payload or is_integer(ttl, 1))
            and ("exp" not in payload or (not isinstance(exp, bool) and isinstance(exp, (int, float)) and math.isfinite(exp)))):
        raise _Bad("STATUS_LIST_INVALID")
    try:
        d = zlib.decompressobj()
        data = d.decompress(b64url_decode(lst["lst"]), MAX_LIST_BYTES)
        if d.unconsumed_tail or not d.eof or d.unused_data:
            raise ValueError("list")
    except Exception:
        raise _Bad("STATUS_LIST_INVALID")
    return payload, int(lst["bits"]), data


def list_value(data, bits, idx):
    idx = int(idx)
    per_byte = 8 // bits
    byte = idx // per_byte
    if byte >= len(data):
        raise _Bad("STATUS_LIST_INVALID")
    return (data[byte] >> ((idx % per_byte) * bits)) & ((1 << bits) - 1)


def record_facts(presentation, parse_presentation, b64url_decode, parse_bytes):
    """Digest of the first issuer-signed JWS (the anchor subject), payload, and issuer key role."""
    jwt, _, jws = parse_presentation(presentation)
    protected = [s["protected"] for s in jws["signatures"]] if jws is not None else [jwt.split(".")[0]]
    scoped = any(parse_bytes(b64url_decode(h))["kid"].startswith(RECORD_KEY_PREFIX) for h in protected)
    payload = parse_bytes(b64url_decode(jwt.split(".")[1]))
    return hashlib.sha256(jwt.encode("ascii")).hexdigest(), payload, scoped


def standing(digest, payload, sources, verify_jwt, canonical_time, epoch_ms, b64url_decode, time_of_ms, checked_at=None, scoped=False):
    """(standing report member, added reasons, whether the report becomes INDETERMINATE)."""
    issuer, issued_at = payload["identity"]["issuer"], payload["issuance"]["issuedAt"]
    proof = payload.get("standingProof")
    source = "STATUS_LOG" if "statusLog" in sources else "STATUS_LIST"
    not_checked = ({"source": source, "status": "NOT_CHECKED"}, ["STANDING_NOT_CHECKED"], False)
    if scoped and proof is None:
        # Snapshot records have no signed partition, so even a valid empty log proves nothing about their standing.
        return not_checked
    if source == "STATUS_LOG":
        try:
            log, as_of, checkpoint = read_log(sources["statusLog"], verify_jwt, canonical_time, epoch_ms)
        except _Bad as error:
            return {"source": source, "status": "NOT_CHECKED"}, [error.code], True
        if (log["issuer"] != issuer or as_of < issued_at or not _matches_scope(proof, checkpoint, checked_at)
                or not _fresh(as_of, checked_at, canonical_time, epoch_ms)):
            return not_checked
        entries = log["entries"]
        incoming = [(e["record"], e["reason"]) for e in entries if e.get("by") == digest]
        if proof is not None:
            # The complete manifest fixes both order and cardinality, including an empty set.
            conflict = incoming != [(s["digest"]["value"], s["reason"]) for s in proof["predecessorManifest"]]
        else:
            # Historic packages name at most 16 predecessors; additional log entries are valid.
            named = set(incoming)
            conflict = any((s["digest"]["value"], s["reason"]) not in named for s in payload.get("supersedes") or [])
        if conflict:
            return {"source": source, "status": "NOT_CHECKED"}, ["STATUS_LOG_CONFLICT"], True
        mine = [e for e in entries if e["record"] == digest]
        # A record of this version without `status` is a copy signed after a later step: a log that does not name it says nothing about it.
        if not mine and not incoming and "status" not in payload and str(payload.get("schema")).endswith("/1.3"):
            return not_checked
        replaced = next((e for e in mine if e["standing"] in ("SUPERSEDED", "CORRECTED")), None)
        withdrawn = next((e for e in mine if e["standing"] == "CONFIRMATION_WITHDRAWN"), None)
        contested = sum(1 for e in mine if e["standing"] == "CONTESTED") > sum(1 for e in mine if e["standing"] == "CONTEST_CLOSED")
        if replaced:
            report = {"source": source, "asOf": as_of, "status": replaced["standing"], "contested": contested, "supersededBy": replaced["by"],
                      "reason": replaced["reason"], "changedAt": replaced["at"]}
        elif withdrawn:
            report = {"source": source, "asOf": as_of, "status": "CONFIRMATION_WITHDRAWN", "contested": contested, "changedAt": withdrawn["at"]}
        else:
            report = {"source": source, "asOf": as_of, "status": "CURRENT", "contested": contested}
        reasons = ([_LIMITATIONS[report["status"]]] if report["status"] in _LIMITATIONS else []) + (["RECORD_CONTESTED"] if contested else [])
        return report, reasons, False
    try:
        list_payload, bits, data = read_list(sources["statusList"], verify_jwt, b64url_decode)
    except _Bad:
        return {"source": source, "status": "NOT_CHECKED"}, ["STATUS_LIST_INVALID"], True
    ref = (payload.get("status") or {}).get("status_list")
    as_of = time_of_ms(int(list_payload["iat"] * 1000))
    if (not ref or list_payload["iss"] != issuer or list_payload["sub"] != ref["uri"] or as_of < issued_at
            or not _matches_scope(proof, list_payload.get("checkpoint"), checked_at)
            or not _fresh(as_of, checked_at, canonical_time, epoch_ms, list_payload.get("ttl", MAX_AGE_SECONDS), list_payload.get("exp"))):
        return not_checked
    try:
        value = list_value(data, bits, ref["idx"])
    except _Bad:
        return {"source": source, "status": "NOT_CHECKED"}, ["STATUS_LIST_INVALID"], True
    if value > 2:
        return {"source": source, "status": "NOT_CHECKED"}, ["STATUS_LIST_INVALID"], True
    report = {"source": source, "asOf": as_of, "status": "NOT_CURRENT" if value == 1 else "CURRENT", "contested": value == 2}
    return report, (["RECORD_NOT_CURRENT"] if value == 1 else []) + (["RECORD_CONTESTED"] if value == 2 else []), False


def check_supersedes(record, demand):
    entries = record.get("supersedes")
    if entries is not None:
        demand(len({s["digest"]["value"] for s in entries}) == len(entries), "INVALID_SUPERSEDES")

    proof = record.get("standingProof")
    if proof is None:
        return
    # Both full and partially disclosed records pass the same schema before this semantic check.
    manifest = proof["predecessorManifest"]
    ref = record.get("status", {}).get("status_list", {})
    demand(ref.get("uri") == record["identity"]["issuer"] + "/statuslists/" + str(int(proof["partition"]))
           and proof["predecessorCount"] == len(manifest)
           and len({s["digest"]["value"] for s in manifest}) == len(manifest)
           and same(entries or [], manifest[-16:])
           and proof["predecessorRoot"] == "sha256:" + hashlib.sha256(canonical_bytes(manifest)).hexdigest(),
           "INVALID_SUPERSEDES")
