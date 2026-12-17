"""S15: the issuer key-history log carried with the trust policy (`issuerHistory`; the same rules as the TypeScript reference verifier,
schema standards/conformity-issuer-history-1.3.schema.json). An append-only, hash-chained list of signed key operations, so
records stay verifiable offline when the issuer's domain is lost: trust flows from a key the relying party pinned, through
signed rotations, never from the domain."""
import hashlib
import re

from . import _ed25519, _p256
from ._json import canonical_bytes
from ._standing import STATUS_KEY_PREFIX

SCHEMA = "https://humanjudgment.org/ns/conformity-issuer-history/1.3"
SIGNATURE_ALGORITHMS = ("EdDSA", "ES256", "ML-DSA-44", "ML-DSA-65")
IMPLEMENTED = ("EdDSA", "ES256")
_TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def entry_digest(entry):
    return "sha256:" + hashlib.sha256(canonical_bytes(entry)).hexdigest()


def _spki(pem):
    return re.sub(r"\s", "", re.sub(r"-----[^-]+-----", "", pem)) if isinstance(pem, str) else ""


def _verify(alg, pem, message, signature):
    if alg == "EdDSA":
        key = _ed25519.public_key_from_pem(pem)
        return key is not None and len(signature) == 64 and _ed25519.verify(key, message, signature)
    key = _p256.public_key_from_pem(pem)
    return key is not None and _p256.verify(key, message, signature)


def _replay(log, fail, canonical_time, b64url_decode):
    """Replays one log: (issuer, {kid: state}, entries, head digest). `fail(code)` raises."""
    if not (isinstance(log, dict) and set(log) == {"schema", "issuer", "entries"} and log["schema"] == SCHEMA
            and isinstance(log["issuer"], str) and log["issuer"] and isinstance(log["entries"], list) and 0 < len(log["entries"]) <= 1000):
        fail("ISSUER_HISTORY_INVALID")
    entries = log["entries"]
    seqs = [e.get("seq") if isinstance(e, dict) else None for e in entries]
    if len(set(map(repr, seqs))) != len(seqs):
        fail("ISSUER_HISTORY_FORK")
    keys, previous = {}, None
    for index, entry in enumerate(entries):
        sigs = entry.get("signatures") if isinstance(entry, dict) else None
        if not (isinstance(entry, dict) and isinstance(entry.get("seq"), (int, float)) and not isinstance(entry["seq"], bool) and entry["seq"] == index + 1
                and isinstance(entry.get("at"), str) and _TIME.match(entry["at"]) and canonical_time(entry["at"])
                and (previous is None or entry["at"] >= previous["at"])
                and isinstance(sigs, list) and 0 < len(sigs) <= 8
                and all(isinstance(s, dict) and set(s) == {"kid", "sig"} and isinstance(s["kid"], str) and isinstance(s["sig"], str) for s in sigs)
                and len({s["kid"] for s in sigs}) == len(sigs)
                and (("prev" not in entry) if index == 0 else entry.get("prev") == entry_digest(previous))):
            fail("ISSUER_HISTORY_INVALID")
        base = {"seq", "at", "op", "signatures"} | (set() if index == 0 else {"prev"})
        added = None
        if entry.get("op") == "ADD_KEY":
            key = entry.get("key")
            if not (set(entry) == base | {"key"} and isinstance(key, dict) and set(key) == {"id", "alg", "publicKeyPem", "validFrom"}
                    and isinstance(key["id"], str) and _KEY_ID.match(key["id"]) and key["id"] not in keys and key["alg"] in SIGNATURE_ALGORITHMS
                    and isinstance(key["publicKeyPem"], str) and _spki(key["publicKeyPem"])
                    and isinstance(key["validFrom"], str) and _TIME.match(key["validFrom"]) and canonical_time(key["validFrom"])):
                fail("ISSUER_HISTORY_INVALID")
            # A checkpoint signer cannot anchor issuer history or authorize a record-key rotation.
            if key["id"].startswith(STATUS_KEY_PREFIX):
                fail("ISSUER_HISTORY_INVALID")
            subject, added = key["id"], key
        elif entry.get("op") in ("RETIRE_KEY", "REVOKE_KEY"):
            state = keys.get(entry.get("keyId")) if isinstance(entry.get("keyId"), str) else None
            until = entry.get("validUntil")
            if not (index > 0 and set(entry) == base | {"keyId", "validUntil"} and state is not None and isinstance(until, str)
                    and _TIME.match(until) and canonical_time(until) and until >= state["key"]["validFrom"] and state["status"] != "REVOKED"
                    and (entry["op"] != "RETIRE_KEY" or state["status"] == "ACTIVE")):
                fail("ISSUER_HISTORY_INVALID")
            subject = entry["keyId"]
        else:
            fail("ISSUER_HISTORY_INVALID")
        message = canonical_bytes({k: v for k, v in entry.items() if k != "signatures"})
        authorized = unsupported = possession = proven = False
        for s in sigs:
            own = added is not None and s["kid"] == added["id"]
            state = keys.get(s["kid"])
            if not own and (state is None or state["status"] != "ACTIVE"):
                fail("ISSUER_HISTORY_INVALID")
            key = added if own else state["key"]
            if key["alg"] not in IMPLEMENTED:
                unsupported = True
                possession = possession or own
                continue
            try:
                signature = b64url_decode(s["sig"])
            except Exception:
                fail("ISSUER_HISTORY_INVALID")
            if not _verify(key["alg"], key["publicKeyPem"], message, signature):
                fail("ISSUER_HISTORY_INVALID")
            if own:
                possession = proven = True
            else:
                authorized = True
        if index == 0:
            authorized = proven
        if added is not None and not possession:
            fail("ISSUER_HISTORY_INVALID")
        if not authorized:
            fail("SIGNATURE_ALGORITHM_UNSUPPORTED" if unsupported else "ISSUER_HISTORY_INVALID")
        if added is not None:
            keys[subject] = {"key": added, "status": "ACTIVE"}
        else:
            keys[subject] = dict(keys[subject], status="RETIRED" if entry["op"] == "RETIRE_KEY" else "REVOKED", validUntil=entry["validUntil"])
        previous = entry
    return log["issuer"], keys, entries, entry_digest(previous)


def apply(trust, fail, canonical_time, b64url_decode):
    """(trust with the logs applied, Report 1.3 `issuerHistory` or None). See applyIssuerHistory in the TypeScript verifier."""
    if not isinstance(trust, dict) or "issuerHistory" not in trust:
        return trust, None
    logs = trust["issuerHistory"]
    if not (isinstance(logs, list) and 0 < len(logs) <= 100):
        fail("ISSUER_HISTORY_INVALID")
    chosen = {}
    for log in logs:
        read = _replay(log, fail, canonical_time, b64url_decode)
        other = chosen.get(read[0])
        if other is not None:
            short, long_ = (other, read) if len(other[2]) <= len(read[2]) else (read, other)
            if any(canonical_bytes(e) != canonical_bytes(long_[2][i]) for i, e in enumerate(short[2])):
                fail("ISSUER_HISTORY_FORK")
            read = long_
        chosen[read[0]] = read
    issuers = dict(trust.get("issuers") or {}) if isinstance(trust.get("issuers"), dict) else trust.get("issuers")
    for issuer, keys, _entries, _head in chosen.values():
        pinned = issuers.get(issuer, []) if isinstance(issuers, dict) and isinstance(issuers.get(issuer, []), list) else []
        anchored = False
        for k in pinned:
            logged = keys.get(k.get("id")) if isinstance(k, dict) and isinstance(k.get("id"), str) else None
            if logged is None:
                continue
            if _spki(k.get("publicKeyPem")) != _spki(logged["key"]["publicKeyPem"]) or k.get("alg", "EdDSA") != logged["key"]["alg"]:
                fail("ISSUER_HISTORY_INVALID")
            anchored = True
        if not anchored:
            fail("ISSUER_HISTORY_INVALID")
        derived = []
        for state in keys.values():
            item = {"id": state["key"]["id"], "publicKeyPem": state["key"]["publicKeyPem"], "status": state["status"],
                    "alg": state["key"]["alg"], "validFrom": state["key"]["validFrom"]}
            if "validUntil" in state:
                item["validUntil"] = state["validUntil"]
            derived.append(item)
        issuers[issuer] = derived + [k for k in pinned if not (isinstance(k, dict) and k.get("id") in keys)]
    report = sorted(({"issuer": r[0], "entries": len(r[2]), "head": r[3]} for r in chosen.values()),
                    key=lambda r: r["issuer"].encode("utf-16-be", "surrogatepass"))
    return {"issuers": issuers}, report
