"""Record module agent-signature: an agent's act signed with the agent's own key, and the person-signed grant a package may
carry for it. A grant that breaks a rule counts as not supplied and never makes the record invalid. Mirrors the TypeScript
reference verifier."""
import base64
import hashlib
import re

from . import _device_signature, _ed25519
from ._json import canonical

GRANT_SCHEMA = "https://humanjudgment.org/ns/conformity-agent-grant/1.0"
GRANTS_PREFIX = "agent-grants/"
LIMITATION = "AGENT_GRANT_CURRENT_STATUS_NOT_IN_RECORD"
PERMISSIONS = ("ACCEPT", "AGREE", "CONFIRM_COUNT", "DECIDE_ITEM", "DELIVER", "QUESTION_ITEM", "REJECT", "REQUEST_CHANGES", "REQUEST_EVIDENCE")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]+")
_GRANT = {"agent", "conditions", "counterparties", "id", "issuer", "parties", "permissions", "results", "schema", "validFrom", "validUntil"}


class AgentSignatureError(Exception):
    pass


def _demand(ok):
    if not ok:
        raise AgentSignatureError("INVALID_AGENT_SIGNATURE")


def _units(value):
    """String length as JavaScript counts it, so both verifiers apply one limit."""
    return len(value.encode("utf-16-le", "surrogatepass")) // 2


def _text(value, limit):
    return isinstance(value, str) and 0 < _units(value) <= limit


def _bytes(value, limit):
    _demand(_text(value, limit) and _TOKEN.fullmatch(value))
    try:
        data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        _demand(False)
    _demand(base64.urlsafe_b64encode(data).rstrip(b"=").decode() == value)
    return data


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def _ascending(value, limit, rule):
    return isinstance(value, list) and len(value) <= limit and all(isinstance(s, str) and rule(s) for s in value) \
        and all(value[i - 1] < value[i] for i in range(1, len(value)))


def _key(der):
    text = base64.b64encode(der).decode()
    pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(text[i:i + 64] for i in range(0, len(text), 64)) + "\n-----END PUBLIC KEY-----\n"
    try:
        return _ed25519.public_key_from_pem(pem)
    except (ValueError, IndexError, TypeError):
        return None


def check_grant(g, canonical_time):
    def listed(value, limit):
        return _ascending(value, limit, lambda s: _DIGEST.fullmatch(s))
    _demand(isinstance(g, dict) and set(g) == _GRANT and g["schema"] == GRANT_SCHEMA and all(_text(g[k], 500) for k in ("id", "issuer")))
    agent = g["agent"]
    _demand(isinstance(agent, dict) and set(agent) == {"id", "name", "publicKey"} and _text(agent["id"], 500) and _text(agent["name"], 500))
    _demand(_ascending(g["permissions"], len(PERMISSIONS), lambda s: s in PERMISSIONS) and g["permissions"]
            and listed(g["parties"], 200) and g["parties"] and all(g[k] is None or listed(g[k], 200) and g[k] for k in ("results", "counterparties")) and listed(g["conditions"], 20)
            and canonical_time(g["validFrom"]) and canonical_time(g["validUntil"]) and g["validFrom"] < g["validUntil"])
    _demand(_key(_bytes(agent["publicKey"], 400)) is not None)


def verify(value, statement):
    """Verify the agent's signature over a rebuilt statement; returns the fingerprint of the agent's key."""
    _demand(isinstance(value, dict) and set(value) == {"algorithm", "grant", "publicKey", "signature"} and value["algorithm"] == "EdDSA"
            and isinstance(value["grant"], str) and _DIGEST.fullmatch(value["grant"]))
    der, signature = _bytes(value["publicKey"], 400), _bytes(value["signature"], 200)
    key = _key(der)
    _demand(key is not None and len(signature) == 64 and _ed25519.verify(key, canonical(statement).encode("utf-8"), signature))
    return hashlib.sha256(der).hexdigest()


def _authorized(record, act, row, file, canonical_time):
    try:
        _demand(isinstance(file, dict) and set(file) == {"deviceSignature", "grant", "opened"} and isinstance(file["opened"], list) and len(file["opened"]) <= 620)
        g, d = file["grant"], row["actor"]["delegation"]
        check_grant(g, canonical_time)
        opened = {}
        for item in file["opened"]:
            _demand(isinstance(item, dict) and set(item) == {"salt", "value"} and len(_bytes(item["salt"], 100)) >= 16)
            opened[digest(item)] = item["value"]
        listed = set(g["conditions"]) | set(g["parties"]) | set(g["results"] or []) | set(g["counterparties"] or [])
        _demand(len(opened) == len(file["opened"]) and set(opened) <= listed)

        def allows(items, value):
            return items is None or any(c in opened and isinstance(opened[c], str) and opened[c] == value for c in items)
        needed = "AGREE" if act == "AGREEMENT" else "DELIVER" if act == "DELIVERY" else row["action"]
        signature = row["agentSignature"]
        _demand(digest(g) == signature["grant"] and g["issuer"] == record["identity"]["issuer"] and g["id"] == d["id"] and allows(g["parties"], row["actor"]["partyId"])
                and g["agent"]["publicKey"] == signature["publicKey"] and needed in g["permissions"] and g["validFrom"] <= row["recordedAt"] < g["validUntil"]
                and d["validFrom"] >= g["validFrom"] and d["validUntil"] <= g["validUntil"] and allows(g["results"], record["identity"]["resultId"])
                and all(p["id"] == row["actor"]["partyId"] or allows(g["counterparties"], p["id"]) for p in record["specification"]["parties"]))
        conditions = []
        for c in g["conditions"]:
            if c in opened:
                value = opened[c]
                _demand(isinstance(value, dict) and set(value) == {"type", "value"} and _text(value["type"], 200))
                conditions.append(value["type"])
        conditions.sort(key=lambda s: s.encode("utf-16-be", "surrogatepass"))
        fingerprint, _ = _device_signature.verify(file["deviceSignature"], g)
        return {"authorization": "VERIFIED", "personKeyFingerprint": fingerprint, "origin": file["deviceSignature"]["origin"],
                "conditions": conditions, "conditionsWithheld": len(g["conditions"]) - len(conditions)}
    except (AgentSignatureError, _device_signature.DeviceSignatureError, KeyError, TypeError, ValueError):
        return {"authorization": "NOT_SUPPLIED"}


def uses(record):
    return any(isinstance(r, dict) and "agentSignature" in r for k in ("agreements", "deliveries", "decisions") for r in record.get(k, []))


def check(record, canonical_time, grants=None, partial=False):
    """Every agent signature, verified; raises AgentSignatureError when one does not hold. With `partial`, lists only the
    signatures that can be rebuilt from what is disclosed and that hold."""
    signed = [x for x in _device_signature.acts(record) if "agentSignature" in x[2]]
    _demand(partial or (LIMITATION in record.get("limitations", [])) == bool(signed))
    out = []
    for act, object_id, row in signed:
        try:
            _demand(row["actor"].get("kind") == "AGENT" and row["actor"].get("delegation") and "deviceSignature" not in row)
            signature = row["agentSignature"]
            _demand(isinstance(signature, dict))
            fingerprint = verify(signature, _device_signature.statement(record, act, object_id, row, "AGENT", signature.get("grant")))
            file = (grants or {}).get(signature["grant"])
            out.append({"objectId": object_id, "act": act, "partyId": row["actor"]["partyId"], "actorId": row["actor"]["id"], "agentKeyFingerprint": fingerprint,
                        "grant": signature["grant"], **(_authorized(record, act, row, file, canonical_time) if file is not None else {"authorization": "NOT_SUPPLIED"})})
        except (AgentSignatureError, _device_signature.DeviceSignatureError, KeyError, TypeError):
            if not partial:
                raise
    return out
