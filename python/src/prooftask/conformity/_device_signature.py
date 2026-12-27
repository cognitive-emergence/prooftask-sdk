"""Record module device-signature: an act signed with a key on the acting person's own device (a WebAuthn credential,
called a passkey). The signed statement is not stored: it is rebuilt from the record. It covers the act, its reasons,
its agreement and the act before it; not the recorded time, the issuer's extensions, deadline marks or later events. Mirrors the TypeScript reference verifier."""
import base64
import hashlib
import json
import re

from . import _ed25519, _p256
from ._json import canonical

STATEMENT_SCHEMA = "https://humanjudgment.org/ns/conformity-act-statement/1.0"
LIMITATION = "DEVICE_SIGNATURE_CONTENT_SHOWN_BY_ORIGIN"
MEMBERS = {"algorithm", "authenticatorData", "clientDataJSON", "origin", "publicKey", "relyingPartyId", "signature"}
_ORIGIN = re.compile(r"(?:https://([a-z0-9.-]+)|http://(localhost))(?::[0-9]{1,5})?")
_TOKEN = re.compile(r"[A-Za-z0-9_-]+")


class DeviceSignatureError(Exception):
    pass


def _demand(ok):
    if not ok:
        raise DeviceSignatureError("INVALID_DEVICE_SIGNATURE")


def _decode(value, limit):
    _demand(isinstance(value, str) and 0 < len(value) <= limit and _TOKEN.fullmatch(value))
    try:
        data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        _demand(False)
    _demand(base64.urlsafe_b64encode(data).rstrip(b"=").decode() == value)
    return data


def _raw_ecdsa(der):
    """A device returns an ECDSA signature as DER; the verifier takes the 64-byte R || S."""
    def integer(at):
        _demand(len(der) > at + 1 and der[at] == 2 and 0 < der[at + 1] <= 33 and len(der) >= at + 2 + der[at + 1])
        body = der[at + 2:at + 2 + der[at + 1]]
        _demand(not body[0] & 0x80 and (len(body) == 1 or body[0] != 0 or body[1] & 0x80))
        value = body.lstrip(b"\0")
        _demand(len(value) <= 32)
        return value.rjust(32, b"\0"), at + 2 + len(body)
    _demand(len(der) > 2 and der[0] == 0x30 and der[1] == len(der) - 2)
    r, at = integer(2)
    s, end = integer(at)
    _demand(end == len(der))
    return r + s


def _refuse(_):
    raise ValueError("not JSON")


def challenge(statement):
    return base64.urlsafe_b64encode(hashlib.sha256(canonical(statement).encode("utf-8")).digest()).rstrip(b"=").decode()


def verify(value, statement):
    """Verify one signature over a rebuilt statement; returns (key fingerprint, whether the key can be copied to other devices)."""
    _demand(isinstance(value, dict) and set(value) == MEMBERS and value["algorithm"] in ("ES256", "EdDSA"))
    der, client_data = _decode(value["publicKey"], 400), _decode(value["clientDataJSON"], 4096)
    data, signature = _decode(value["authenticatorData"], 2048), _decode(value["signature"], 200)
    origin, relying = value["origin"], value["relyingPartyId"]
    _demand(isinstance(origin, str) and isinstance(relying, str) and len(origin) <= 300)
    match = _ORIGIN.fullmatch(origin)
    name = match and (match.group(1) or match.group(2))
    _demand(name and relying and (name == relying or name.endswith("." + relying)))
    try:
        client = json.loads(client_data.decode("utf-8"), parse_constant=_refuse)
    except (ValueError, RecursionError):
        _demand(False)
    _demand(isinstance(client, dict) and client.get("type") == "webauthn.get" and client.get("challenge") == challenge(statement)
            and client.get("origin") == origin and client.get("crossOrigin") is not True)
    _demand(len(data) >= 37 and data[:32] == hashlib.sha256(relying.encode("utf-8")).digest() and data[32] & 0x05 == 0x05)
    text = base64.b64encode(der).decode()
    pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(text[i:i + 64] for i in range(0, len(text), 64)) + "\n-----END PUBLIC KEY-----\n"
    signed = data + hashlib.sha256(client_data).digest()
    try:
        if value["algorithm"] == "EdDSA":
            key = _ed25519.public_key_from_pem(pem)
            valid = key is not None and len(signature) == 64 and _ed25519.verify(key, signed, signature)
        else:
            key = _p256.public_key_from_pem(pem)
            valid = key is not None and _p256.verify(key, signed, _raw_ecdsa(signature))
    except (ValueError, IndexError, TypeError):
        valid = False
    _demand(valid)
    return hashlib.sha256(der).hexdigest(), bool(data[32] & 0x08)


def statement(record, act, object_id, row, actor_kind="PERSON", grant=None):
    at = next((i for i, h in enumerate(record["history"]) if h["objectId"] == object_id), None)
    _demand(at is not None)
    earlier = [h["eventDigest"] for h in record["history"][:at] if h["kind"] in ("AGREEMENT", "DELIVERY", "DECISION")]
    return {"schema": STATEMENT_SCHEMA, "issuer": record["identity"]["issuer"], "act": act, "actorKind": actor_kind, "grant": grant,
            "specificationDigest": row["specificationDigest"],
            "partyId": row["actor"]["partyId"], "actorId": row["actor"]["id"], "previousActDigest": earlier[-1] if earlier else None,
            "obligation": row.get("obligation"), "respondsToDecisionId": row.get("respondsToDecisionId"),
            "manifestDigest": None if act == "AGREEMENT" else row["manifestDigest"], "deliveryId": row["deliveryId"] if act == "DECISION" else None,
            "decision": {"action": row["action"], "note": row["note"], "acceptedWithoutFileMatch": row.get("acceptedWithoutFileMatch") is True,
                         "criteria": [{"criterionId": c["criterionId"], "verdict": c["verdict"], "note": c["note"], "issues": c.get("issues", [])}
                                      for c in row["criteria"]]}
            if act == "DECISION" else None}


def acts(record):
    return [("AGREEMENT", r["id"], r) for r in record["agreements"]] + [("DELIVERY", r["reference"]["id"], r) for r in record["deliveries"]] \
        + [("DECISION", r["reference"]["id"], r) for r in record["decisions"]]


def check(record, partial=False):
    """Every device signature of a complete record, verified; raises DeviceSignatureError when one does not hold. With
    `partial` (a presentation that withholds content), lists only those that can be rebuilt and that hold."""
    signed = [x for x in acts(record) if "deviceSignature" in x[2]]
    _demand(partial or (LIMITATION in record.get("limitations", [])) == bool(signed))
    out = []
    for act, object_id, row in signed:
        try:
            _demand(row["actor"].get("kind") != "AGENT")
            fingerprint, syncable = verify(row["deviceSignature"], statement(record, act, object_id, row))
            out.append({"objectId": object_id, "act": act, "partyId": row["actor"]["partyId"], "actorId": row["actor"]["id"],
                        "keyFingerprint": fingerprint, "origin": row["deviceSignature"]["origin"], "syncable": syncable})
        except (DeviceSignatureError, KeyError, TypeError):
            if not partial:
                raise
    return out
