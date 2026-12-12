"""S45 and S19: the standing of a record after it was issued (the same rules as the TypeScript reference verifier; texts
standards/conformity-status-log-1.3.md and standards/conformity-status-lists-1.3.md). A correction is a later record that
names the earlier one in `supersedes`; the issuer's append-only, hash-chained status log names records by digest only. A
Token Status List re-encodes the same standing. Supplying either never changes the record's own verdict."""
import hashlib
import re
import zlib

from ._json import canonical, canonical_bytes, is_integer

LOG_SCHEMA = "https://humanjudgment.org/ns/conformity-status-log/1.3"
HEAD_TYP = "conformity-status-log+jwt"
LIST_TYP = "statuslist+jwt"
STANDINGS = ("SUPERSEDED", "CORRECTED", "CONTESTED", "CONTEST_CLOSED", "CONFIRMATION_WITHDRAWN")
MAX_ENTRIES = 1000000
MAX_COPIES = 16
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
    if not (header.get("typ") == HEAD_TYP and _exact(payload, ("iss", "iat", "seq", "at", "hash")) and payload["iss"] == log["issuer"]
            and payload["seq"] == len(log["entries"]) and not isinstance(payload["seq"], bool) and canonical_time(payload["at"])
            and (previous is None or payload["at"] >= previous["at"]) and payload["hash"] == (entry_digest(previous) if previous else None)):
        raise _Bad()
    return log, payload["at"], payload["iat"]


def read_log(value, verify_jwt, canonical_time, epoch_ms):
    copies = value if isinstance(value, list) else [value]
    if not copies or len(copies) > MAX_COPIES:
        raise _Bad()
    read = []
    for copy in copies:
        log, at, iat = _read_copy(copy, verify_jwt, canonical_time)
        if iat * 1000 != epoch_ms(at):
            raise _Bad()
        read.append((log, at))
    if len({log["issuer"] for log, _ in read}) != 1:
        raise _Bad()
    chosen = read[0]
    for r in read[1:]:
        if len(r[0]["entries"]) > len(chosen[0]["entries"]) or (len(r[0]["entries"]) == len(chosen[0]["entries"]) and r[1] > chosen[1]):
            chosen = r
    for log, _ in read:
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
    ttl = payload.get("ttl")
    if not (header.get("typ") == LIST_TYP and _exact(payload, ("iss", "iat", "sub", "status_list"), ("ttl", "exp")) and isinstance(payload["sub"], str)
            and _exact(lst, ("bits", "lst")) and lst["bits"] in (1, 2, 4, 8) and not isinstance(lst["bits"], bool) and isinstance(lst["lst"], str)
            and (ttl is None or (is_integer(ttl) and ttl > 0))):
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
    """(digest, payload) of a record presentation: the digest is SHA-256 of the first issuer-signed JWS (the anchor subject)."""
    jwt, _, _ = parse_presentation(presentation)
    payload = parse_bytes(b64url_decode(jwt.split(".")[1]))
    return hashlib.sha256(jwt.encode("ascii")).hexdigest(), payload


def standing(digest, payload, sources, verify_jwt, canonical_time, epoch_ms, b64url_decode, time_of_ms):
    """(standing report member, added reasons, whether the report becomes INDETERMINATE)."""
    issuer, issued_at = payload["identity"]["issuer"], payload["issuance"]["issuedAt"]
    source = "STATUS_LOG" if "statusLog" in sources else "STATUS_LIST"
    not_checked = ({"source": source, "status": "NOT_CHECKED"}, ["STANDING_NOT_CHECKED"], False)
    if source == "STATUS_LOG":
        try:
            log, as_of = read_log(sources["statusLog"], verify_jwt, canonical_time, epoch_ms)
        except _Bad as error:
            return {"source": source, "status": "NOT_CHECKED"}, [error.code], True
        if log["issuer"] != issuer or as_of < issued_at:
            return not_checked
        entries = log["entries"]
        for s in payload.get("supersedes") or []:
            entry = next((e for e in entries if e["record"] == s["digest"]["value"] and e["standing"] in ("SUPERSEDED", "CORRECTED")), None)
            if entry is None or entry["by"] != digest or entry["reason"] != s["reason"]:
                return {"source": source, "status": "NOT_CHECKED"}, ["STATUS_LOG_CONFLICT"], True
        mine = [e for e in entries if e["record"] == digest]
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
    if not ref or list_payload["iss"] != issuer or list_payload["sub"] != ref["uri"] or as_of < issued_at:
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
