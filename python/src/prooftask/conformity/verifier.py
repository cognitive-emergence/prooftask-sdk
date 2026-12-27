"""Offline Conformity 1.0/1.1/1.2 verifier written from the published specification (standards/, including the
verification procedure of standards/conformity-verification-1.2.md), plus the unpublished 1.3 candidate (reporter
attribution, standards/conformity-record-1.3.md and conformity-verification-1.3.md) and the implementer's guide
(docs/developers/CONFORMITY_VERIFIER.md). It is a second, independent reading of the format:
it shares no code with the JavaScript reference verifier.

Scope: Records as full Packages and as partial SD-JWT presentations, Status statements and Summaries, with
issuer keys the relying party supplies. Optional RFC 3161 and Bitcoin evidence is checked against independent
receiver-held trust. Eligible native event heads use the ordered, issuer-signed JEP commitments.

No network access, no system clock unless the caller omits checkedAt for a Status, no product-specific handlers.
"""
import base64
import hashlib
import json
import os
import re
from datetime import date as _calendar_date, datetime, timedelta, timezone

from . import _agent_decision, _agent_signature, _device_signature, _anchors, _ed25519, _translations, _issuer_history, _modules, _p256, _participation, _party_signing, _references, _standing
from ._json import InputError, canonical, canonical_bytes, decode_utf8, is_integer, parse_bytes, parse_text, same

RECORD_10 = "https://humanjudgment.org/ns/conformity-record/1.0"
RECORD_11 = "https://humanjudgment.org/ns/conformity-record/1.1"
RECORD_12 = "https://humanjudgment.org/ns/conformity-record/1.2"
RECORD_13 = "https://humanjudgment.org/ns/conformity-record/1.3"
SUPPLEMENTED = (RECORD_11, RECORD_12, RECORD_13)
# S21 (conformity-sd-jwt-vc-profile-1.3.md): the JOSE typ of a record, and of its SD-JWT VC form with the credential type.
RECORD_TYP, VC_RECORD_TYP = "sd-jwt", "dc+sd-jwt"
RECORD_VCT = "https://humanjudgment.org/vct/conformity-record/1"
PACKAGE = "https://humanjudgment.org/ns/conformity-package/1.0"
SUMMARY = "https://humanjudgment.org/ns/conformity-summary/1.0"
STATUS = "https://humanjudgment.org/ns/conformity-status/1.0"
REPORT_10 = "https://humanjudgment.org/ns/conformity-verification/1.0"
REPORT_11 = "https://humanjudgment.org/ns/conformity-verification/1.1"
REPORT_12 = "https://humanjudgment.org/ns/conformity-verification/1.2"
REPORT_13 = "https://humanjudgment.org/ns/conformity-verification/1.3"
REPORTS = {RECORD_10: REPORT_10, RECORD_11: REPORT_11, RECORD_12: REPORT_12, RECORD_13: REPORT_13}
REPORTER_LIMITATION = "ACTOR_ATTRIBUTION_REPORTER_ASSERTION"
REPORTER_STATEMENT_SCHEME = "urn:conformity:reporter-statement"
ACCEPTERMS = "https://humanjudgment.org/ns/accepterms/2027"
NATIVE_TSTO_PROFILE = "https://humanjudgment.org/profiles/conformity/1.0"
KNOWN_KINDS = ("AGREEMENT", "DELIVERY", "DECISION", "EVALUATION")
KIND_SCOPE = {"AGREEMENT": "AGREE", "DELIVERY": "DELIVER", "DECISION": "JUDGE", "EVALUATION": "VERIFY"}
SD_RESERVED = ("_sd", "_sd_alg", "...")

_HERE = os.path.dirname(os.path.abspath(__file__))


def _data(name):
    with open(os.path.join(_HERE, "data", name), "rb") as handle:
        return parse_bytes(handle.read())


# Reports use the current catalog (1.3); a record's limitations come from the catalog of its own version.
# S34: the 1.3 catalog is structured; verifiers read reasons[].code.
REASONS = frozenset(r["code"] for r in _data("conformity-reasons-1.3.json")["reasons"])
# Records 1.0 and 1.1 may list only the published 1.1 codes that Conformity 1.2 also registers. A Record 1.1 keeps the
# Report 1.1 identifier; one that carries INDETERMINATE, anchors or a 1.2 reason is read against the 1.2 schema and catalog.
_REASONS_12 = frozenset(_data("conformity-reasons-1.2.json")["reasons"])
_LIMITATIONS_11 = frozenset(_data("conformity-reasons-1.1.json")["reasons"]) & _REASONS_12
LIMITATION_CATALOGS = {RECORD_10: _LIMITATIONS_11, RECORD_11: _LIMITATIONS_11, RECORD_12: _REASONS_12, RECORD_13: REASONS}
SCHEMAS = {RECORD_10: _data("conformity-record.schema.json"), RECORD_11: _data("conformity-record-1.1.schema.json"),
           RECORD_12: _data("conformity-record-1.2.schema.json"), RECORD_13: _data("conformity-record-1.3.schema.json"),
           STATUS: _data("conformity-status.schema.json"), SUMMARY: _data("conformity-summary.schema.json")}


class Fail(Exception):
    """One registered reason code; the artifact is INVALID."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class UnsupportedEvidence(Exception):
    """Reserved for callers that handled unsupported evidence in earlier releases."""


def demand(ok, code):
    if not ok:
        raise Fail(code)


# ---------- encodings ----------
_B64URL = re.compile(r"[A-Za-z0-9_-]+\Z")


def b64url_decode(text, allow_empty=False):
    if allow_empty and text == "":
        return b""
    demand(isinstance(text, str) and _B64URL.match(text) is not None and len(text) % 4 != 1, "INVALID_BASE64URL")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    demand(b64url(data) == text, "INVALID_BASE64URL")  # canonical: no stray trailing bits
    return data


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def json_digest(value):
    """`sha256:` + lowercase hex over the JCS bytes (canonical-json.md)."""
    return "sha256:" + sha256_hex(canonical_bytes(value))


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58_decode(text):
    demand(isinstance(text, str) and 0 < len(text) <= 200 and all(c in _B58 for c in text), "INVALID_BASE58")
    number = 0
    for char in text:
        number = number * 58 + _B58.index(char)
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\0" * (len(text) - len(text.lstrip("1"))) + body


# ---------- time ----------
_CANONICAL_TIME = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{3})Z\Z", re.ASCII)
_RFC3339 = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?(Z|[+-]\d{2}:\d{2})\Z", re.ASCII)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _instant(match, offset="Z"):
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    fraction = match.group(7) or "0"
    stamp = datetime(year, month, day, hour, minute, second, int(fraction.ljust(3, "0")) * 1000, tzinfo=timezone.utc)
    if offset != "Z":
        sign = 1 if offset[0] == "+" else -1
        stamp -= sign * timedelta(hours=int(offset[1:3]), minutes=int(offset[4:6]))
    return stamp


def epoch_ms(text):
    """Milliseconds of an RFC 3339 instant, or None (used only to compare with a JWT NumericDate)."""
    match = _RFC3339.match(text) if isinstance(text, str) else None
    if not match:
        return None
    try:
        delta = _instant(match, match.group(8)) - _EPOCH
    except ValueError:
        return None
    return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000


def canonical_time(text):
    """A canonical UTC timestamp YYYY-MM-DDTHH:MM:SS.mmmZ naming a real calendar instant."""
    match = _CANONICAL_TIME.match(text) if isinstance(text, str) else None
    if not match or int(match.group(1)) == 0:
        return False
    try:
        _instant(match)
    except ValueError:
        return False
    return True


def require_time(text):
    demand(canonical_time(text), "INVALID_CONFORMITY_INPUT")


def time_of_ms(ms):
    stamp = _EPOCH + timedelta(milliseconds=ms)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (stamp.microsecond // 1000)


# ---------- issuer identity ----------
_HOST = re.compile(r"[a-z0-9.-]+(?::[0-9]{1,5})?\Z")


def issuer_did(origin):
    """did:web for a canonical HTTPS origin (issuer-discovery.md); raises for anything that is not one."""
    demand(isinstance(origin, str) and origin.startswith("https://"), "INVALID_ISSUER_ORIGIN")
    host = origin[len("https://"):]
    demand(_HOST.match(host) is not None and not host.startswith(".") and ".." not in host
           and not host.endswith(":443"), "INVALID_ISSUER_ORIGIN")
    if ":" in host:
        demand(0 < int(host.split(":")[1]) < 65536 and host.split(":")[1] == str(int(host.split(":")[1])), "INVALID_ISSUER_ORIGIN")
    return "did:web:" + host.replace(":", "%3A")


def issuer_origin_of_did(did):
    demand(isinstance(did, str) and did.startswith("did:web:"), "ISSUER_IDENTIFIER_MISMATCH")
    origin = "https://" + did[len("did:web:"):].replace("%3A", ":").replace("%3a", ":")
    try:
        demand(issuer_did(origin) == did, "ISSUER_IDENTIFIER_MISMATCH")
    except Fail:
        raise Fail("ISSUER_IDENTIFIER_MISMATCH")
    return origin


# ---------- trusted keys ----------
class KeyPolicy:
    """The relying party's issuer keys. `weigh_revoked` lets a REVOKED key verify historical records whose use is
    then judged against independent time (package standard 1.2); Status and Summary never set it."""

    def __init__(self, trust, weigh_revoked=False):
        issuers = trust.get("issuers") if isinstance(trust, dict) else None
        if not isinstance(issuers, dict):
            raise Fail("RESULT_TRUST_INVALID")
        self.issuers = issuers
        self.weigh_revoked = weigh_revoked
        self.revoked_uses = []
        # S11: what was done with each issuer signature of a JSON-serialized record (Report 1.3 `issuerSignatures`).
        self.issuer_signatures = None

    def key(self, origin, kid, at, alg="EdDSA", checkpoint=False):
        demand(isinstance(kid, str) and kid.startswith(_standing.STATUS_KEY_PREFIX) == checkpoint, "UNTRUSTED_ISSUER_KEY")
        issuer_did(origin)
        require_time(at)
        matching = [k for k in self.issuers.get(origin, []) if isinstance(k, dict) and k.get("id") == kid]
        demand(len(matching) == 1, "UNTRUSTED_ISSUER_KEY")
        k = matching[0]
        valid_from, valid_until, status = k.get("validFrom"), k.get("validUntil"), k.get("status")
        for bound in (valid_from, valid_until):
            if bound is not None:
                require_time(bound)
        if status == "REVOKED" and self.weigh_revoked:
            demand(valid_from is None or at >= valid_from, "ISSUER_KEY_NOT_VALID_AT_ISSUANCE")
            self.revoked_uses.append(valid_until)
        else:
            demand(status in ("ACTIVE", "RETIRED") and (valid_from is None or at >= valid_from)
                   and (valid_until is None or at < valid_until), "ISSUER_KEY_NOT_VALID_AT_ISSUANCE")
        pem = k.get("publicKeyPem") if isinstance(k.get("publicKeyPem"), str) else None
        raw = None if pem is None else _ed25519.public_key_from_pem(pem) if alg == "EdDSA" else _p256.public_key_from_pem(pem) if alg == "ES256" else None
        demand(raw is not None, "UNSUPPORTED_KEY_TYPE")
        return raw


def revoked_decision(uses, independent_time=None):
    """Status and extra reasons for records whose signatures needed a REVOKED key (package-1.2)."""
    if not uses:
        return "VERIFIED_WITH_LIMITATIONS", []
    if independent_time is not None and all(u is not None and independent_time < u for u in uses):
        return "VERIFIED_WITH_LIMITATIONS", ["ISSUER_KEY_REVOKED_PRE_EXPOSURE_PROVEN"]
    return "INDETERMINATE", ["ISSUER_KEY_REVOKED_TIME_UNPROVEN"] + (
        ["HISTORICAL_KEY_VALIDITY_UNKNOWN"] if any(u is None for u in uses) else [])


# ---------- compact JWS ----------
SIGNATURE_ALGORITHMS = ("EdDSA", "ES256", "ML-DSA-44", "ML-DSA-65")
# The registered algorithms this verifier implements: Ed25519 and ECDSA P-256 with SHA-256 (RFC 7518 section 3.4).
IMPLEMENTED_ALGORITHMS = ("EdDSA", "ES256")


def verify_jws_signature(alg, public_key, signing_input, signature):
    if len(signature) != 64:
        return False
    if alg == "EdDSA":
        return _ed25519.verify(public_key, signing_input, signature)
    return alg == "ES256" and _p256.verify(public_key, signing_input, signature)


def _signature_set(value, count):
    """S11: the issuer signature set every protected header of a current record lists (`sigs`), one {alg, kid} per signature."""
    demand(isinstance(value, list) and len(value) == count
           and all(isinstance(e, dict) and set(e) == {"alg", "kid"} and isinstance(e["alg"], str) and isinstance(e["kid"], str) for e in value)
           and len({e["kid"] for e in value}) == count, "ISSUER_SIGNATURE_SET_MISMATCH")
    return value


def _claims_time(payload):
    iat = payload.get("iat") if isinstance(payload, dict) else None
    demand(isinstance(payload, dict) and isinstance(payload.get("iss"), str) and not isinstance(iat, bool)
           and isinstance(iat, (int, float)) and is_integer(iat * 1000), "INVALID_JWT_CLAIMS")
    return time_of_ms(int(iat * 1000))


def verify_compact_jwt(token, keys, agile=False):
    """`agile` (a 1.3 record, S11; TypeScript: verifyCompactJwt): any registered header alg, equal to the selected trust key's
    alg; an allow-listed algorithm this verifier does not implement is SIGNATURE_ALGORITHM_UNSUPPORTED (INDETERMINATE)."""
    parts = token.split(".")
    demand(len(parts) == 3, "INVALID_JWT")
    header_bytes = b64url_decode(parts[0])
    demand(len(header_bytes) <= 4096, "LIMIT_EXCEEDED")
    header, payload = parse_bytes(header_bytes), parse_bytes(b64url_decode(parts[1]))
    record13 = agile and isinstance(payload, dict) and payload.get("schema") == RECORD_13
    allowed = {"alg", "kid", "typ", "sigs"} if record13 else {"alg", "kid", "typ"}
    demand(isinstance(header, dict) and (header.get("alg") in SIGNATURE_ALGORITHMS if record13 else header.get("alg") == "EdDSA")
           and isinstance(header.get("kid"), str) and set(header) <= allowed, "UNSUPPORTED_JWT_HEADER")
    at = _claims_time(payload)
    if record13:
        # A header listing more signatures than the one a compact JWS carries: the others were removed.
        if "sigs" in header:
            demand(_signature_set(header["sigs"], 1) == [{"alg": header["alg"], "kid": header["kid"]}], "ISSUER_SIGNATURE_SET_MISMATCH")
        matching = [k for k in keys.issuers.get(payload["iss"], []) if isinstance(k, dict) and k.get("id") == header["kid"]]
        if len(matching) == 1:
            demand(matching[0].get("alg", "EdDSA") == header["alg"], "UNTRUSTED_ISSUER_KEY")
            demand(header["alg"] in IMPLEMENTED_ALGORITHMS, "SIGNATURE_ALGORITHM_UNSUPPORTED")
    standing = header.get("typ") in (_standing.HEAD_TYP, _standing.LIST_TYP)
    demand(not (standing and header["kid"].startswith(_standing.RECORD_KEY_PREFIX)), "UNTRUSTED_ISSUER_KEY")
    signature = b64url_decode(parts[2])
    demand(len(signature) == 64, "INVALID_SIGNATURE")
    public_key = keys.key(payload["iss"], header["kid"], at, header["alg"], standing and "checkpoint" in payload)
    demand(verify_jws_signature(header["alg"], public_key, (parts[0] + "." + parts[1]).encode("ascii"), signature), "INVALID_SIGNATURE")
    return header, payload


def verify_general_jws(jws, keys):
    """S11 dual signing (TypeScript: verifyGeneralJws): a current record in the JWS JSON general serialization with 1-4 issuer
    signatures. Every protected header lists the same signature set; a signature under a trusted key whose algorithm this
    verifier implements must verify; at least one must. Returns (headers, payload, results)."""
    demand(isinstance(jws, dict) and set(jws) == {"payload", "signatures"} and isinstance(jws["payload"], str)
           and isinstance(jws["signatures"], list) and 1 <= len(jws["signatures"]) <= 4, "INVALID_SD_JWT")
    payload = parse_bytes(b64url_decode(jws["payload"]))
    demand(isinstance(payload, dict) and payload.get("schema") == RECORD_13, "INVALID_SD_JWT")
    at = _claims_time(payload)
    headers = []
    for s in jws["signatures"]:
        demand(isinstance(s, dict) and isinstance(s.get("protected"), str) and isinstance(s.get("signature"), str)
               and set(s) <= {"protected", "signature", "header"}, "INVALID_SD_JWT")
        header_bytes = b64url_decode(s["protected"])
        demand(len(header_bytes) <= 4096, "LIMIT_EXCEEDED")
        header = parse_bytes(header_bytes)
        demand(isinstance(header, dict) and header.get("alg") in SIGNATURE_ALGORITHMS and isinstance(header.get("kid"), str)
               and set(header) <= {"alg", "kid", "typ", "sigs"}, "UNSUPPORTED_JWT_HEADER")
        demand(not header["kid"].startswith(_standing.STATUS_KEY_PREFIX), "UNTRUSTED_ISSUER_KEY")
        headers.append(header)
    listed = _signature_set(headers[0].get("sigs"), len(headers))
    for i, h in enumerate(headers):
        demand(_signature_set(h.get("sigs"), len(headers)) == listed and listed[i] == {"alg": h["alg"], "kid": h["kid"]}, "ISSUER_SIGNATURE_SET_MISMATCH")
    before, results, unrevoked = len(keys.revoked_uses), [], False
    for s, h in zip(jws["signatures"], headers):
        matching = [k for k in keys.issuers.get(payload["iss"], []) if isinstance(k, dict) and k.get("id") == h["kid"]]
        if not matching:
            results.append({"kid": h["kid"], "alg": h["alg"], "result": "KEY_NOT_TRUSTED"})
            continue
        demand(len(matching) == 1 and matching[0].get("alg", "EdDSA") == h["alg"], "UNTRUSTED_ISSUER_KEY")
        if h["alg"] not in IMPLEMENTED_ALGORITHMS:
            results.append({"kid": h["kid"], "alg": h["alg"], "result": "ALGORITHM_UNSUPPORTED"})
            continue
        signature = b64url_decode(s["signature"])
        demand(len(signature) == 64, "INVALID_SIGNATURE")
        public_key = keys.key(payload["iss"], h["kid"], at, h["alg"])
        demand(verify_jws_signature(h["alg"], public_key, (s["protected"] + "." + jws["payload"]).encode("ascii"), signature), "INVALID_SIGNATURE")
        unrevoked = unrevoked or matching[0].get("status") != "REVOKED"
        results.append({"kid": h["kid"], "alg": h["alg"], "result": "VERIFIED"})
    if not any(r["result"] == "VERIFIED" for r in results):
        raise Fail("SIGNATURE_ALGORITHM_UNSUPPORTED" if any(r["result"] == "ALGORITHM_UNSUPPORTED" for r in results) else "UNTRUSTED_ISSUER_KEY")
    # A signature under a key that is not REVOKED verified: a REVOKED key's other signature on the record is not weighed.
    if unrevoked:
        del keys.revoked_uses[before:]
    return headers, payload, results


def parse_presentation(presentation):
    """A record presentation in either serialization: (jwt, disclosures, jws). `jwt` is the compact JWS of the first
    signature, the anchored subject in both forms; `jws` is the JSON serialization or None for the compact form."""
    if presentation.lstrip().startswith("{"):
        jws = parse_text(presentation, 17 * 1024 * 1024)
        demand(isinstance(jws, dict) and isinstance(jws.get("payload"), str) and isinstance(jws.get("signatures"), list) and jws["signatures"], "INVALID_SD_JWT")
        first = jws["signatures"][0]
        demand(isinstance(first, dict) and isinstance(first.get("protected"), str) and isinstance(first.get("signature"), str), "INVALID_SD_JWT")
        header = first.get("header")
        if header is not None or "header" in first:
            demand(isinstance(header, dict) and list(header) == ["disclosures"] and isinstance(header["disclosures"], list)
                   and all(isinstance(d, str) and d and "~" not in d for d in header["disclosures"]), "INVALID_SD_JWT")
        demand(all(isinstance(s, dict) and "header" not in s for s in jws["signatures"][1:]), "INVALID_SD_JWT")
        return first["protected"] + "." + jws["payload"] + "." + first["signature"], list(header["disclosures"]) if header else [], jws
    parts = presentation.split("~")
    jwt, disclosures = parts[0], parts[1:]
    demand(len(parts) >= 2 and disclosures[-1] == "" and all(disclosures[:-1]), "INVALID_SD_JWT")
    return jwt, disclosures[:-1], None


# ---------- SD-JWT (RFC 9901 profile of conformity-record.md) ----------
def _contains_reserved(value):
    if isinstance(value, dict):
        return any(k in SD_RESERVED or _contains_reserved(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_contains_reserved(v) for v in value)
    return False


def resolve_disclosures(payload, encoded_list):
    available = {}
    for encoded in encoded_list:
        decoded = parse_bytes(b64url_decode(encoded))
        demand(isinstance(decoded, list) and len(decoded) in (2, 3) and isinstance(decoded[0], str), "INVALID_DISCLOSURE")
        try:
            salt = b64url_decode(decoded[0])
        except Fail:
            raise Fail("INVALID_DISCLOSURE")
        demand(len(salt) >= 16, "INVALID_DISCLOSURE")
        if len(decoded) == 3:
            demand(isinstance(decoded[1], str) and decoded[1] not in ("_sd", "..."), "INVALID_DISCLOSURE")
        digest = b64url(hashlib.sha256(encoded.encode("ascii")).digest())
        demand(digest not in available, "DUPLICATE_DISCLOSURE")
        available[digest] = decoded
    referenced, used, missing = set(), set(), []

    def take(digest, in_array):
        demand(isinstance(digest, str), "INVALID_DISCLOSURE_DIGEST")
        try:
            demand(len(b64url_decode(digest)) == 32, "INVALID_DISCLOSURE_DIGEST")
        except Fail:
            raise Fail("INVALID_DISCLOSURE_DIGEST")
        demand(digest not in referenced, "DUPLICATE_DISCLOSURE_DIGEST")
        referenced.add(digest)
        found = available.get(digest)
        if found is None:
            missing.append(digest)
            return None
        demand(in_array == (len(found) == 2), "DISCLOSURE_LOCATION_MISMATCH")
        used.add(digest)
        return found

    def walk(value, depth):
        demand(depth <= 64, "DISCLOSURE_DEPTH_EXCEEDED")
        if isinstance(value, list):
            out = []
            for item in value:
                if isinstance(item, dict) and "..." in item:
                    demand(len(item) == 1, "INVALID_ARRAY_DISCLOSURE")
                    found = take(item["..."], True)
                    if found is not None:
                        out.append(walk(found[1], depth + 1))
                else:
                    out.append(walk(item, depth + 1))
            return out
        if isinstance(value, dict):
            demand("..." not in value, "INVALID_ARRAY_DISCLOSURE")
            out = {k: walk(v, depth + 1) for k, v in value.items() if k not in ("_sd", "_sd_alg")}
            if "_sd" in value:
                demand(isinstance(value["_sd"], list), "INVALID_DISCLOSURE_DIGEST")
                for digest in value["_sd"]:
                    found = take(digest, False)
                    if found is not None:
                        demand(found[1] not in out, "DUPLICATE_CLAIM")
                        out[found[1]] = walk(found[2], depth + 1)
            if "_sd_alg" in value:
                demand(depth == 0 and value["_sd_alg"] == "sha-256", "UNSUPPORTED_SD_ALGORITHM")
            return out
        return value

    resolved = walk(payload, 0)
    demand(len(used) == len(available), "UNREFERENCED_DISCLOSURE")
    # Nested commitments are forbidden in this profile: no disclosed value may carry SD-JWT syntax.
    demand(not any(_contains_reserved(d[-1]) for d in available.values()), "NESTED_DISCLOSURE_FORBIDDEN")
    return resolved, len(used), len(referenced), missing


# ---------- bounded JSON Schema subset (the vocabulary the published schemas use) ----------
def _pattern(pattern):
    # ECMAScript `$` matches only at the end; Python's also matches before a final newline. `\d` is ASCII only.
    if pattern.endswith("$") and not pattern.endswith("\\$"):
        pattern = pattern[:-1] + r"\Z"
    return re.compile(pattern, re.ASCII)


def check_schema(value, schema, root=None):
    root = root or schema

    def fail():
        raise Fail("INVALID_SCHEMA_SHAPE")

    def visit(v, rule, depth):
        if depth > 64:
            raise Fail("SCHEMA_DEPTH_EXCEEDED")
        if "$ref" in rule:
            demand(rule["$ref"].startswith("#/$defs/"), "EXTERNAL_SCHEMA_REF_FORBIDDEN")
            return visit(v, root["$defs"][rule["$ref"][len("#/$defs/"):]], depth + 1)
        if "anyOf" in rule:
            for alternative in rule["anyOf"]:
                try:
                    visit(v, alternative, depth + 1)
                    return None
                except Fail:
                    continue
            fail()
        if "const" in rule and not same(v, rule["const"]):
            fail()
        if "enum" in rule and not any(same(v, option) for option in rule["enum"]):
            fail()
        kind = rule.get("type")
        if kind == "null" and v is not None:
            fail()
        if kind == "object":
            if not isinstance(v, dict) or any(k not in v for k in rule.get("required", [])):
                fail()
            properties = rule.get("properties", {})
            for key, child in v.items():
                if key in properties:
                    visit(child, properties[key], depth + 1)
                elif rule.get("additionalProperties") is False:
                    fail()
                elif isinstance(rule.get("additionalProperties"), dict):
                    visit(child, rule["additionalProperties"], depth + 1)
        if kind == "array":
            if not isinstance(v, list) or len(v) < rule.get("minItems", 0) or len(v) > rule.get("maxItems", 100000):
                fail()
            if rule.get("uniqueItems") and len({canonical(item) for item in v}) != len(v):
                fail()
            for item in v:
                visit(item, rule.get("items", {}), depth + 1)
        if kind == "string":
            if not isinstance(v, str) or len(v) < rule.get("minLength", 0) or len(v) > rule.get("maxLength", 20000000):
                fail()
            if "pattern" in rule and not _pattern(rule["pattern"]).search(v):
                fail()
        if kind == "integer" and not is_integer(v, rule.get("minimum"), rule.get("maximum")):
            fail()
        if kind == "boolean" and not isinstance(v, bool):
            fail()
        return None

    canonical(value)
    visit(value, schema, 0)


def partial_schema(schema):
    """The record schema with the members the native issuer may conceal made optional (conformity-record.md,
    "SD-JWT encoding"): actor and party names and identifiers, criteria and decision notes."""
    relaxed = json.loads(json.dumps(schema))
    actor = relaxed["$defs"]["actor"]
    actor["required"] = [k for k in actor["required"] if k not in ("name", "identifiers")]
    parties = relaxed["properties"]["specification"]["properties"]["parties"]["items"]
    parties["required"] = [k for k in parties["required"] if k not in ("name", "identifiers")]
    relaxed["properties"]["specification"]["properties"]["criteria"]["minItems"] = 0
    decisions = relaxed["properties"]["decisions"]["items"]
    decisions["required"] = [k for k in decisions["required"] if k != "note"]
    notices = relaxed["properties"].get("terminationNotices", {}).get("items")
    if notices:
        # W1: a termination notice's statement and its response's statement are each one disclosure.
        notices["required"] = [k for k in notices["required"] if k != "statement"]
        response = next(r for r in notices["properties"]["response"]["anyOf"] if r.get("type") == "object")
    contests = relaxed["properties"].get("contests", {}).get("items")
    if contests:
        contests["required"] = [k for k in contests["required"] if k != "statement"]
        response["required"] = [k for k in response["required"] if k != "statement"]
    return relaxed


PARTIAL_SCHEMAS = {k: partial_schema(v) for k, v in SCHEMAS.items() if k in (RECORD_10,) + SUPPLEMENTED}

# ---------- record semantics ----------
_NAMESPACE = re.compile(r"[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*){2,}\Z", re.ASCII)
_URI = re.compile(r"[a-z][a-z0-9+.-]*:", re.ASCII)
_PROFILE = re.compile(r"[A-Z][A-Z0-9_]{0,127}\Z", re.ASCII)
_REF = re.compile(r"sha256:[a-f0-9]{64}\Z", re.ASCII)
_DURATION = re.compile(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d{1,3})?)S)?)?\Z", re.ASCII)
TERMS = {"SA": "FIRST_PARTY", "BD": "SECOND_PARTY", "MV": "THIRD_PARTY", "TI": "THIRD_PARTY", "BE": "SECOND_PARTY", "BR": "SECOND_PARTY"}
OUTCOMES = {"MET": "CONFORM", "MET_WITH_ISSUES": "CONFORM", "NEEDS_CHANGES": "NONCONFORM", "NOT_MET": "NONCONFORM", "UNDETERMINED": "INDETERMINATE"}
NEXT_STATE = {"ACCEPT": "CONFORM", "REJECT": "NONCONFORM", "REQUEST_CHANGES": "CHANGES_REQUESTED", "REQUEST_EVIDENCE": "AWAITING_EVIDENCE"}
_GRANDFATHERED = frozenset(("art-lojban cel-gaulish en-gb-oed i-ami i-bnn i-default i-enochian i-hak i-klingon i-lux i-mingo "
                            "i-navajo i-pwn i-tao i-tay i-tsu no-bok no-nyn sgn-be-fr sgn-be-nl sgn-ch-de zh-guoyu zh-hakka "
                            "zh-min zh-min-nan zh-xiang").split())


def language_tag(tag):
    """RFC 5646 well-formed (no registry), rejecting repeated variants and repeated extension singletons."""
    if not isinstance(tag, str) or not 0 < len(tag) <= 255 or not tag.isascii():
        return False
    lower = tag.lower()
    if lower in _GRANDFATHERED:
        return True
    parts, i = lower.split("-"), 0
    full = lambda p, s: re.fullmatch(p, s, re.ASCII) is not None  # noqa: E731
    at = lambda j: parts[j] if j < len(parts) else ""  # noqa: E731
    if parts[0] == "x":
        return len(parts) > 1 and all(full(r"[a-z0-9]{1,8}", p) for p in parts[1:])
    if not full(r"[a-z]{2,8}", parts[0]):
        return False
    i = 1
    if len(parts[0]) <= 3:
        for _ in range(3):
            if full(r"[a-z]{3}", at(i)):
                i += 1
            else:
                break
    if full(r"[a-z]{4}", at(i)):
        i += 1
    if full(r"[a-z]{2}|[0-9]{3}", at(i)):
        i += 1
    variants = set()
    while full(r"[a-z0-9]{5,8}|[0-9][a-z0-9]{3}", at(i)):
        if at(i) in variants:
            return False
        variants.add(at(i))
        i += 1
    singletons = set()
    while full(r"[0-9a-wy-z]", at(i)):
        if at(i) in singletons:
            return False
        singletons.add(at(i))
        i += 1
        start = i
        while full(r"[a-z0-9]{2,8}", at(i)):
            i += 1
        if i == start:
            return False
    if at(i) == "x":
        i += 1
        start = i
        while full(r"[a-z0-9]{1,8}", at(i)):
            i += 1
        if i == start:
            return False
    return i == len(parts)


def duration_ok(text):
    match = _DURATION.match(text) if isinstance(text, str) else None
    return bool(match) and any(g is not None for g in match.groups()) and not text.endswith("T")


def check_extensions(slot, handlers):
    demand(isinstance(slot, dict) and isinstance(slot.get("extensions"), dict) and isinstance(slot.get("critical"), list), "INVALID_EXTENSION_SLOT")
    demand(len(set(slot["critical"])) == len(slot["critical"]), "DUPLICATE_CRITICAL_EXTENSION")
    demand(all(_NAMESPACE.match(k) for k in slot["extensions"]), "INVALID_EXTENSION_NAMESPACE")
    demand("org.humanjudgment.party-signature" not in slot["extensions"], "PARTY_HELD_SIGNATURE_NOT_IMPLEMENTED")
    for name in slot["critical"]:
        demand(name in slot["extensions"] and name in handlers, "UNSUPPORTED_CRITICAL_EXTENSION")


def specification_digest(spec):
    body = {k: v for k, v in spec.items() if k != "reference"}
    body["reference"] = {k: v for k, v in spec["reference"].items() if k != "digest"}
    return json_digest(body)


def object_digest(obj):
    body = {k: v for k, v in obj.items() if k not in ("reference", "eventDigest")}
    body["reference"] = {k: v for k, v in obj["reference"].items() if k != "digest"}
    return json_digest(body)


def check_limitations(record):
    codes = record.get("limitations", [])
    demand(isinstance(codes, list) and len(codes) <= 1000 and len(set(map(str, codes))) == len(codes)
           and all(isinstance(c, str) and c in LIMITATION_CATALOGS[record["schema"]] for c in codes), "INVALID_RECORD_LIMITATIONS")
    return list(codes)


def operation_attributions(record, with_events):
    actions = [(obj["id"], "AGREEMENT", obj) for obj in record["agreements"]]
    actions.extend((obj["reference"]["id"], "EVALUATION" if obj.get("purpose") == "EVALUATION" else kind, obj) for kind, objects in
                   (("DELIVERY", record["deliveries"]), ("DECISION", record["decisions"])) for obj in objects)
    if not any(obj["actor"].get("attribution", {}).get("evidenceRef") for _, _, obj in actions):
        return {}
    pending = {key: (kind, obj) for key, kind, obj in actions}
    demand(len(pending) == len(actions), "INVALID_ACTOR_ATTRIBUTION")
    rows = []
    for event in record["history"]:
        if event["kind"] not in {"AGREEMENT", "DELIVERY", "DECISION", "EVALUATION"}:
            continue
        linked = pending.pop(event["objectId"], None)
        demand(linked is not None, "INVALID_ACTOR_ATTRIBUTION")
        kind, obj = linked
        demand(kind == event["kind"] and obj["recordedAt"] == event["recordedAt"]
               and obj["eventDigest"] == event["eventDigest"], "INVALID_ACTOR_ATTRIBUTION")
        actor = obj["actor"]
        claim = actor.get("attribution", {})
        reporter = claim.get("basis") == "REPORTER_ASSERTION"
        if "evidenceRef" in claim:
            demand(claim["evidenceRef"] == event["objectId"] and ("stepUp" not in claim or "sessionMethod" in claim),
                   "INVALID_ACTOR_ATTRIBUTION")
            if "delegatedAction" in claim:
                scope = claim["delegatedAction"]["scope"]
                demand(scope == KIND_SCOPE.get(event["kind"]) and (actor.get("delegation") is None or actor["delegation"]["scope"] == scope),
                       "INVALID_ACTOR_ATTRIBUTION")
        rows.append({"objectId": event["objectId"], "actorId": actor["id"], "kind": event["kind"],
                     "recordedAt": event["recordedAt"], "declaredBy": claim.get("reporter", record["identity"]["issuer"]),
                     "basis": claim.get("basis", "RECORDER_ASSERTION"),
                     "bindingMethod": claim.get("bindingMethod", "REPORTER" if reporter else "UNSPECIFIED"),
                     "assurance": claim.get("assurance", "REPORTED_BY_PLATFORM" if reporter else "ASSERTION_ONLY"),
                     "evidenceRef": event["objectId"], "eventDigest": event["eventDigest"],
                     "evidenceStatus": "SIGNED_EVENT_CHECKED" if with_events else "SIGNED_EVENT_NOT_INCLUDED",
                     **{k:claim[k] for k in ("sessionMethod","stepUp","delegatedAction") if k in claim}})
    demand(not pending, "INVALID_ACTOR_ATTRIBUTION")
    return {"actorEvidence": rows}


def check_reporters(record):
    """The distinct reporter origins a record names, ascending by UTF-16 code units (conformity-verification-1.3.md).
    Each is an HTTPS origin other than the issuer, and the record declares the reporter limitation exactly when it names one.
    Only a Record 1.3 can carry the member; for earlier versions the result is empty."""
    reporters = []
    for row in record["agreements"] + record["deliveries"] + record["decisions"]:
        attribution = row["actor"].get("attribution") if isinstance(row.get("actor"), dict) else None
        if not attribution or attribution["basis"] != "REPORTER_ASSERTION":
            continue
        try:
            issuer_did(attribution["reporter"])
        except Fail:
            raise Fail("INVALID_ACTOR_ATTRIBUTION")
        demand(attribution["reporter"] != record["identity"]["issuer"], "INVALID_ACTOR_ATTRIBUTION")
        if attribution["reporter"] not in reporters:
            reporters.append(attribution["reporter"])
    demand((REPORTER_LIMITATION in record.get("limitations", [])) == bool(reporters), "INVALID_ACTOR_ATTRIBUTION")
    return sorted(reporters, key=lambda origin: origin.encode("utf-16-be"))


NO_DECISION_LIMITATION = "NO_DECISION_NOT_ACCEPTANCE"
NON_DELIVERY_LIMITATION = "NON_DELIVERY_NOT_FAULT"
TERMINATION_NOTICE_LIMITATION = "TERMINATION_NOTICE_NOT_ADJUDICATED"
LATE_DECISION_LIMITATION = "DECISION_AFTER_REVIEW_DEADLINE"
LATE_DELIVERY_LIMITATION = "DELIVERY_AFTER_DELIVERY_DEADLINE"
FILE_MATCH_LIMITATION = "ACCEPTED_WITHOUT_FILE_MATCH"
DECISION_WITHDRAWN_LIMITATION = "DECISION_WITHDRAWN"
DECISION_CONTESTED_LIMITATIONS = ("DECISION_CONTESTED_BY_FIRST_PARTY", "DECISION_CONTESTED_BY_SECOND_PARTY")
KNOWN_ISSUE_LIMIT = 20
_DATE = re.compile(r"(\d{4})-(\d\d)-(\d\d)\Z", re.ASCII)


def calendar_date(value):
    """A real calendar date YYYY-MM-DD (TypeScript: isCalendarDate)."""
    match = _DATE.match(value) if isinstance(value, str) else None
    if match is None:
        return False
    try:
        _calendar_date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    except ValueError:
        return False
    return True


def check_issues(c, parties=None, rule=None):
    """Known issues are present exactly on a MET_WITH_ISSUES verdict: 1 to 20, each with a description; with the participation
    module the responsible parties are listed by id."""
    if c["verdict"] != "MET_WITH_ISSUES":
        demand("issues" not in c, "INVALID_CRITERION_ISSUES")
        return
    issues = c.get("issues")
    demand(isinstance(issues, list) and 0 < len(issues) <= KNOWN_ISSUE_LIMIT and all(
        isinstance(i, dict) and isinstance(i.get("description"), str) and len(i["description"]) > 0
        and _participation.issue_parties_ok(i, parties or {}, rule) and calendar_date(i.get("dueDate")) for i in issues), "INVALID_CRITERION_ISSUES")


def record_statement_members(record, partial=False):
    """The report members noDecision and knownIssues (TypeScript: recordStatementMembers), present only when the record carries them."""
    out = {}
    if "standingProof" in record:
        out["standingProof"] = record["standingProof"]
    supersedes = record.get("supersedes")
    if supersedes is not None:
        # S45: what the record states it supersedes.
        out["supersedes"] = [{"id": s["id"], "digest": {"alg": s["digest"]["alg"], "value": s["digest"]["value"]}, "reason": s["reason"]} for s in supersedes]
    none = record.get("noDecision")
    if none is not None:
        out["noDecision"] = {"deliveryId": none["deliveryId"], "reviewDeadline": none["reviewDeadline"], "asOf": none["asOf"]}
    missing = record.get("nonDelivery")
    if missing is not None:
        out["nonDelivery"] = {"deadline": missing["deadline"], "asOf": missing["asOf"]}
    if record.get("specification", {}).get("actorRequirements"):
        out["actorRequirements"] = actor_requirement_status(record)
    unmatched = [d["reference"]["id"] for d in record.get("decisions", []) if isinstance(d, dict) and "acceptedWithoutFileMatch" in d]
    if unmatched:
        out["acceptedWithoutFileMatch"] = unmatched
    late = [d for d in record.get("decisions", []) if isinstance(d, dict) and "afterReviewDeadline" in d]
    if late:
        out["lateDecisions"] = [{"decisionId": d["reference"]["id"], "reviewDeadline": d["afterReviewDeadline"]["reviewDeadline"],
                                 "decidedAt": d["recordedAt"]} for d in late]
    late_deliveries = [d for d in record.get("deliveries", []) if isinstance(d, dict) and "afterDeliveryDeadline" in d]
    if late_deliveries:
        out["lateDeliveries"] = [{"deliveryId": d["reference"]["id"], "deliveryDeadline": d["afterDeliveryDeadline"]["deliveryDeadline"],
                                  "deliveredAt": d["recordedAt"]} for d in late_deliveries]
    if any(isinstance(r, dict) and "deviceSignature" in r for k in ("agreements", "deliveries", "decisions") for r in record.get(k, [])):
        out["deviceSignatures"] = device_signatures(record, partial)
    if record.get("specification", {}).get("agentDecisions") and not partial:
        out["agentDecisions"] = agent_decisions(record)
    withdrawals = record.get("withdrawals")
    if withdrawals is not None:
        out["withdrawals"] = [{"decisionId": w["decisionId"], "recordedAt": w["recordedAt"]} for w in withdrawals]
    contests = record.get("contests")
    if contests is not None:
        out["contests"] = [{"id": c["id"], "by": c["by"], "decisionId": c["decisionId"], "recordedAt": c["recordedAt"], "closedAt": c["closedAt"]} for c in contests]
    notices = record.get("terminationNotices")
    if notices is not None:
        out["terminationNotices"] = [{"id": n["id"], "by": n["by"], "recordedAt": n["recordedAt"],
                                      "respondedAt": n["response"]["recordedAt"] if n.get("response") else None} for n in notices]
    issues = []
    for d in record.get("decisions", []):
        for c in d.get("criteria", []) if isinstance(d.get("criteria"), list) else []:
            if isinstance(c, dict) and isinstance(c.get("criterionId"), str) and isinstance(c.get("issues"), list):
                issues.extend({"decisionId": d["reference"]["id"], "criterionId": c["criterionId"], "description": i["description"],
                               **({"responsibleParties": i["responsibleParties"]} if "responsibleParties" in i else {"responsibleParty": i["responsibleParty"]}),
                               "dueDate": i["dueDate"]} for i in c["issues"])
    if issues:
        out["knownIssues"] = issues
    # S40: each party with its side and function and whether its agreement is recorded; S42: each obligation's state.
    spec = record.get("specification") or {}
    if "participation" in spec:
        agreed = {a["actor"]["partyId"] for a in record.get("agreements", [])}
        out["parties"] = [{"id": x["id"], "role": x["role"], "side": x["side"], "function": x["function"], "agreed": x["id"] in agreed} for x in spec["parties"]]
    if "obligations" in spec and "obligationStates" in record:
        out["obligations"] = [{"id": o["id"], "kind": o["kind"], "dueAt": o["window"]["dueAt"], "reviewBy": o["window"]["reviewBy"],
                               "state": st["state"], "deliveryId": st["deliveryId"], "decisionId": st["decisionId"]}
                              for o, st in zip(spec["obligations"], record["obligationStates"])]
    return out


def _duration_ms(text):
    demand(duration_ok(text), "INVALID_ELAPSED_DURATION")
    match = _DURATION.match(text)
    days, hours, minutes, seconds = (match.group(i) for i in range(1, 5))
    return round((int(days or 0) * 86400 + int(hours or 0) * 3600 + int(minutes or 0) * 60 + float(seconds or 0)) * 1000)


def actor_requirement_status(record):
    """S33/A8 (TypeScript: actorRequirementStatus): every recorded act obeys the agreed rule for its party and act."""
    rules = record["specification"].get("actorRequirements") or []
    demand(len({(r["party"], r["act"]) for r in rules}) == len(rules), "INVALID_ACTOR_REQUIREMENT")
    acts = ([(a["party"], "AGREEMENT", a["actor"]) for a in record["agreements"]]
            + [("FIRST_PARTY", "DELIVERY", d["actor"]) for d in record["deliveries"]]
            + [(d["judgeParty"], "DECISION", d["actor"]) for d in record["decisions"] if d.get("purpose") != "EVALUATION"])
    out = []
    for rule in rules:
        matching = [actor for party, act, actor in acts if party == rule["party"] and act == rule["act"]]
        for actor in matching:
            grant = actor["delegation"]
            if rule["rule"] == "NATURAL_PERSON_REQUIRED":
                demand(grant is None, "INVALID_ACTOR_REQUIREMENT")
            elif grant is not None:
                demand(("scopes" not in rule or grant["scope"] in rule["scopes"])
                       and ("maxValidity" not in rule or epoch_ms(grant["validUntil"]) - epoch_ms(grant["validFrom"]) <= _duration_ms(rule["maxValidity"])),
                       "INVALID_ACTOR_REQUIREMENT")
        out.append({"party": rule["party"], "act": rule["act"], "rule": rule["rule"], "status": "MET" if matching else "NOT_YET_RECORDED"})
    return out


def check_file_match(record):
    """I11 (TypeScript: checkFileMatch): only an acceptance may be marked as made without matching the received files, only where
    the specification records that matching is not required, and the limitation is listed exactly then."""
    marked = [d for d in record["decisions"] if "acceptedWithoutFileMatch" in d]
    demand((FILE_MATCH_LIMITATION in record.get("limitations", [])) == bool(marked)
           and all(d["action"] == "ACCEPT" and record["specification"].get("fileMatchBeforeAcceptance") == "NOT_REQUIRED" for d in marked),
           "INVALID_FILE_MATCH_STATEMENT")


def device_signatures(record, partial=False):
    """The device-signature module (TypeScript: checkDeviceSignatures)."""
    try:
        return _device_signature.check(record, partial)
    except _device_signature.DeviceSignatureError as error:
        demand(False, str(error))


def agent_signatures(record, grants=None, partial=False):
    """The agent-signature module (TypeScript: checkAgentSignatures)."""
    try:
        return _agent_signature.check(record, canonical_time, grants, partial)
    except (_agent_signature.AgentSignatureError, _device_signature.DeviceSignatureError):
        demand(False, "INVALID_AGENT_SIGNATURE")


def agent_decisions(record):
    """The agent-decision module (TypeScript: checkAgentDecisions)."""
    try:
        return _agent_decision.check(record)
    except _agent_decision.AgentDecisionError as error:
        demand(False, str(error))


def agent_grant_files(record, files):
    """The grant files a signed act names by digest (TypeScript: agentGrantFiles)."""
    found = {}
    named = [o["agentSignature"]["grant"] for k in ("agreements", "deliveries", "decisions") for o in record[k] if "agentSignature" in o]
    for name in named:
        try:
            entry = files[_agent_signature.GRANTS_PREFIX + name[7:] + ".json"]
            data = _file_bytes(entry)
            value = parse_bytes(data)
            if entry.get("mediaType") == "application/json" and "sha256:" + sha256_hex(data) == entry.get("sha256") and len(data) <= 256 * 1024 \
                    and isinstance(value, dict) and _agent_signature.digest(value.get("grant")) == name:
                found[name] = value
        except (Fail, InputError, ValueError, KeyError, TypeError):
            continue
    return found


def check_late_deliveries(record, obligations=None):
    """The timing module (TypeScript: checkLateDeliveries): deliveries marked as recorded after their agreed deadline; with
    obligations, each against its own obligation's due date, or its review date for a requested correction."""
    marked = [d for d in record["deliveries"] if "afterDeliveryDeadline" in d]
    demand((LATE_DELIVERY_LIMITATION in record.get("limitations", [])) == bool(marked), "INVALID_LATE_DELIVERY")
    for d in marked:
        require_time(d["afterDeliveryDeadline"]["deliveryDeadline"])
        demand(d["recordedAt"] > d["afterDeliveryDeadline"]["deliveryDeadline"], "INVALID_LATE_DELIVERY")
    if obligations is None:
        return
    for d in record["deliveries"]:
        window = obligations[d["obligation"]]["window"]
        due = window["dueAt"] if d["respondsToDecisionId"] is None else window["reviewBy"]
        demand(d["recordedAt"] <= due if "afterDeliveryDeadline" not in d else d["afterDeliveryDeadline"]["deliveryDeadline"] == due, "INVALID_LATE_DELIVERY")


def check_late_decisions(record, obligations=None):
    """W2 (TypeScript: checkLateDecisions): decisions marked as made after the agreed review deadline; with obligations, each
    against its own obligation's review deadline."""
    marked = [d for d in record["decisions"] if "afterReviewDeadline" in d]
    demand((LATE_DECISION_LIMITATION in record.get("limitations", [])) == bool(marked), "INVALID_LATE_DECISION")
    if obligations is not None:
        for d in record["decisions"]:
            due = obligations[d["obligation"]]["window"]["reviewBy"]
            demand(d["recordedAt"] <= due if "afterReviewDeadline" not in d else d["afterReviewDeadline"]["reviewDeadline"] == due and d["recordedAt"] > due, "INVALID_LATE_DECISION")
        return
    if not marked:
        return
    deadline = marked[0]["afterReviewDeadline"]["reviewDeadline"]
    require_time(deadline)
    none = record.get("noDecision")
    demand(all(d["recordedAt"] <= deadline if "afterReviewDeadline" not in d
               else d["afterReviewDeadline"]["reviewDeadline"] == deadline and d["recordedAt"] > deadline for d in record["decisions"])
           and (none is None or none["reviewDeadline"] == deadline), "INVALID_LATE_DECISION")


def check_termination_notices(record, issued_at):
    """W1 termination notices (TypeScript: checkTerminationNotices): party statements after both agreed, at most one per party in
    time order, each response after its notice, all events distinct from the history; the limitation exactly when present."""
    notices = record.get("terminationNotices")
    demand((TERMINATION_NOTICE_LIMITATION in record.get("limitations", [])) == (notices is not None), "INVALID_TERMINATION_NOTICE")
    if notices is None:
        return
    first = sorted(a["recordedAt"] for a in record["agreements"] if a["party"] == "FIRST_PARTY")
    second = sorted(a["recordedAt"] for a in record["agreements"] if a["party"] == "SECOND_PARTY")
    agreed = max(first[0], second[0]) if first and second else None
    digests, parties, previous = {h["eventDigest"] for h in record["history"]}, set(), ""
    for n in notices:
        require_time(n["recordedAt"])
        demand(agreed is not None and n["recordedAt"] >= agreed and n["recordedAt"] >= previous and n["recordedAt"] <= issued_at
               and n["by"] not in parties and n["eventDigest"] not in digests, "INVALID_TERMINATION_NOTICE")
        parties.add(n["by"])
        digests.add(n["eventDigest"])
        previous = n["recordedAt"]
        response = n.get("response")
        if response is not None:
            require_time(response["recordedAt"])
            demand(n["recordedAt"] <= response["recordedAt"] <= issued_at and response["eventDigest"] not in digests, "INVALID_TERMINATION_NOTICE")
            digests.add(response["eventDigest"])


def validate_record(record, handlers):
    """Structure, digests and the one closure machine (conformity-record.md). Returns the derived state."""
    _modules.check_declared(record, record.get("schema") == RECORD_13, demand)
    check_schema(record, SCHEMAS[record["schema"]])
    _modules.check_members(record, record["schema"] == RECORD_13, demand)
    check_limitations(record)
    check_reporters(record)
    _party_signing.check_signing_members(record, language_tag, demand)
    _standing.check_supersedes(record, demand)
    _references.check_references(record, demand)
    demand(_URI.match(record["identity"]["resultId"]) is not None, "INVALID_RECORD_IDENTITY")
    issuer_did(record["identity"]["issuer"])
    demand(_PROFILE.match(record["profile"]) is not None or _URI.match(record["profile"]) is not None, "INVALID_PROFILE")
    issued_at = record["issuance"]["issuedAt"]
    require_time(issued_at)
    check_extensions(record, handlers)
    spec = record["specification"]
    check_extensions(spec, handlers)
    commitments = record["commitments"]
    committed = [commitments["tsto"]] + commitments["jepEvents"] + [commitments["attachmentManifest"]]
    demand(len({c["path"] for c in committed}) == len(committed) and all(safe_path(c["path"]) and c["mediaType"] and _REF.match(c["sha256"]) for c in committed), "INVALID_EVIDENCE_COMMITMENT")
    # S26 (TypeScript: validateRecord): a 1.3 record under acceptance terms this verifier does not interpret cannot be checked here.
    if record["schema"] == RECORD_13 and not spec["acceptanceTerms"]["terms"].startswith(ACCEPTERMS + "#"):
        raise Fail("ACCEPTANCE_TERMS_NOT_SUPPORTED")
    references = spec.get("externalReferences") or []
    demand(len({(r["scheme"], r["id"]) for r in references}) == len(references), "INVALID_EXTERNAL_REFERENCES")
    ref = spec["reference"]
    demand(isinstance(ref.get("id"), str) and ref["id"] and is_integer(ref.get("version"), 1) and _REF.match(ref["digest"]), "INVALID_REFERENCE")
    demand(ref["digest"] == specification_digest(spec), "SPECIFICATION_DIGEST_MISMATCH")
    terms = spec["acceptanceTerms"]
    code = terms["terms"][len(ACCEPTERMS) + 1:]
    demand(terms["terms"] == ACCEPTERMS + "#" + code and code in TERMS, "INVALID_ACCEPTANCE_TERMS")
    demand(duration_ok(terms["judgmentWindow"]) and duration_ok(terms["defectNotificationPeriod"]), "INVALID_ELAPSED_DURATION")
    demand(spec["textLanguage"] is None or language_tag(spec["textLanguage"]), "INVALID_LANGUAGE_TAG")
    demand(0 < len(spec["criteria"]) <= 1000, "INVALID_CRITERIA")
    criteria = {}
    for c in spec["criteria"]:
        demand(c["id"] and c["id"] not in criteria and all(isinstance(c[k], str) for k in ("title", "requirement", "evidenceRequired")), "INVALID_CRITERIA")
        demand(c["determinability"] in ("MACHINE", "MEASURED", "HUMAN"), "INVALID_DETERMINABILITY")
        check_extensions(c, handlers)
        criteria[c["id"]] = c
    parties = {}
    for p in spec["parties"]:
        demand(p["id"] and p["id"] not in parties and p["role"] in ("FIRST_PARTY", "SECOND_PARTY", "THIRD_PARTY"), "INVALID_PARTY")
        demand(all(_URI.match(i["scheme"]) and i["value"] for i in p["identifiers"]), "INVALID_PARTY_IDENTIFIER")
        check_extensions(p, handlers)
        parties[p["id"]] = p["role"]
    demand("FIRST_PARTY" in parties.values() and "SECOND_PARTY" in parties.values(), "REQUIRED_PARTIES_MISSING")
    # S40/S42 (modules participation and obligations): absent in a two-party, one-thread record.
    rule = _participation.participation_rule(spec, parties, demand)
    obligations = _participation.obligation_rules(spec, set(criteria), rule, demand, require_time, epoch_ms)
    threaded = rule is not None or obligations is not None

    def check_actor(actor, party, at, scope):
        demand(actor["id"] and parties.get(actor["partyId"]) == party, "ACTOR_PARTY_MISMATCH")
        check_extensions(actor, handlers)
        demand(all(_URI.match(i["scheme"]) and i["value"] for i in actor["identifiers"]), "INVALID_PARTY_IDENTIFIER")
        if record["schema"] == RECORD_13:
            demand(actor.get("kind") == ("AGENT" if actor["delegation"] is not None else "PERSON"), "INVALID_ACTOR_KIND")
        grant = actor["delegation"]
        if grant is not None:
            require_time(grant["validFrom"])
            require_time(grant["validUntil"])
            demand(grant["principal"] and grant["id"] and grant["scope"] == scope and grant["validFrom"] <= at < grant["validUntil"], "INVALID_DELEGATION")

    objects = {}

    def add(object_id, kind, at, event_digest):
        require_time(at)
        demand(object_id and object_id not in objects and _REF.match(event_digest) and at <= issued_at, "INVALID_OBJECT_EVENT")
        objects[object_id] = (kind, at, event_digest)

    for a in record["agreements"]:
        demand(a["specificationDigest"] == ref["digest"] and (a["party"] in ("FIRST_PARTY", "SECOND_PARTY") or (rule is not None and a["party"] == "THIRD_PARTY")), "AGREEMENT_BINDING_INVALID")
        check_actor(a["actor"], a["party"], a["recordedAt"], "AGREE")
        add(a["id"], "AGREEMENT", a["recordedAt"], a["eventDigest"])
    deliveries = {}
    for index, d in enumerate(record["deliveries"]):
        demand(d["reference"]["id"] not in deliveries, "DUPLICATE_DELIVERY")
        deliveries[d["reference"]["id"]] = d
    for index, d in enumerate(record["deliveries"]):
        check_extensions(d, handlers)
        previous = record["deliveries"][index - 1]["reference"]["id"] if index else None
        demand(d["specificationDigest"] == ref["digest"] and d["reference"]["version"] == index + 1 and _REF.match(d["manifestDigest"])
               and (threaded or d["previousDeliveryId"] == previous), "DELIVERY_BINDING_INVALID")
        check_actor(d["actor"], "FIRST_PARTY", d["recordedAt"], "DELIVER")
        _participation.check_delivery_party(d, rule, obligations, demand)
        demand(d["reference"]["digest"] == object_digest(d), "DELIVERY_DIGEST_MISMATCH")
        add(d["reference"]["id"], "DELIVERY", d["recordedAt"], d["eventDigest"])
    decisions = {}
    for d in record["decisions"]:
        demand(d["reference"]["id"] not in decisions, "DUPLICATE_DECISION")
        decisions[d["reference"]["id"]] = d
    for index, d in enumerate(record["decisions"]):
        check_extensions(d, handlers)
        delivery = deliveries.get(d["deliveryId"])
        demand(delivery is not None and d["specificationDigest"] == ref["digest"] and d["reference"]["version"] == index + 1
               and d["manifestDigest"] == delivery["manifestDigest"] and d["recordedAt"] >= delivery["recordedAt"], "DECISION_BINDING_INVALID")
        demand(d["verb"] == "J" or (d["verb"] == "V" and d["judgeParty"] == "THIRD_PARTY"), "PARTY_VERIFICATION_FORBIDDEN")
        evaluation = d.get("purpose") == "EVALUATION"
        if evaluation:
            demand(d["verb"] == "V" and d["judgeParty"] == "THIRD_PARTY" and d["action"] == "EVALUATE", "EVALUATION_PARTY_OR_ACTION_INVALID")
        else:
            demand(d["judgeParty"] == TERMS[code], "TERMS_JUDGE_MISMATCH")
        check_actor(d["actor"], d["judgeParty"], d["recordedAt"], "VERIFY" if evaluation else "JUDGE")
        _participation.check_decision_party(d, delivery, rule, obligations, demand)
        ids = [c["criterionId"] for c in d["criteria"]]
        if evaluation:
            demand(ids and len(set(ids)) == len(ids), "EXACT_AGREED_CRITERIA_REQUIRED")
        else:
            demand(obligations is not None or (len(ids) == len(criteria) and len(set(ids)) == len(criteria)), "EXACT_AGREED_CRITERIA_REQUIRED")
        for c in d["criteria"]:
            if record["schema"] == RECORD_13:
                demand(c.get("judgedBy") == d["actor"].get("kind"), "INVALID_CRITERION_DECISION")
            demand(c["criterionId"] in criteria and c["outcome"] == OUTCOMES.get(c["verdict"]), "CRITERION_OUTCOME_MISMATCH")
            check_issues(c, parties, rule)
            if evaluation:
                demand(c["verdict"] != "MET_WITH_ISSUES", "INVALID_CRITERION_ISSUES")
            if evaluation:
                demand(criteria[c["criterionId"]]["determinability"] != "HUMAN", "EVALUATION_REQUIRES_DETERMINABLE_CRITERIA")
            if code == "MV":
                demand(criteria[c["criterionId"]]["determinability"] != "HUMAN", "TERMS_DETERMINABILITY_MISMATCH")
        demand(evaluation or d["action"] in NEXT_STATE, "INVALID_DECISION_ACTION")
        verdicts = [c["verdict"] for c in d["criteria"]]
        # "An ACCEPT decision requires all MET verdicts" (code registered by the 1.2 catalog).
        if d["action"] == "ACCEPT":
            demand(all(v in ("MET", "MET_WITH_ISSUES") for v in verdicts), "ACCEPTANCE_NOT_CONFORM")
        if d["action"] == "REQUEST_CHANGES":
            demand(any(v in ("NEEDS_CHANGES", "NOT_MET") for v in verdicts), "CHANGE_REASON_MISSING")
        if d["action"] == "REQUEST_EVIDENCE":
            demand("UNDETERMINED" in verdicts, "EVIDENCE_REASON_MISSING")
        if d["action"] == "REJECT":
            demand("NOT_MET" in verdicts, "REJECTION_REASON_MISSING")
        demand(d["reference"]["digest"] == object_digest(d), "DECISION_DIGEST_MISMATCH")
        add(d["reference"]["id"], "EVALUATION" if evaluation else "DECISION", d["recordedAt"], d["eventDigest"])

    state, delivery_id, decision_id, previous, last_at = "OPEN", None, None, None, ""
    seen, agreed, seen_objects = set(), set(), set()
    # W4 (TypeScript: validateRecord): a namespaced step the record names as the withdrawal of the current decision ends the
    # steps after that decision; the delivery awaits a decision again, and a later decision on it is current.
    withdrawal_at = {w["eventDigest"]: w["decisionId"] for w in (record.get("withdrawals") or [])} if record["schema"] == RECORD_13 and not threaded else {}
    decided_at, blocked_at = {}, None
    for index, e in enumerate(record["history"]):
        require_time(e["recordedAt"])
        demand(e["id"] not in seen and e["eventDigest"] not in seen and e["recordedAt"] >= last_at and e["recordedAt"] <= issued_at
               and _REF.match(e["eventDigest"]) and e["previousDigest"] == previous, "HISTORY_CHAIN_INVALID")
        if e["kind"] not in KNOWN_KINDS:
            # Unknown unnamespaced events are errors; unknown namespaced events poison interpretation.
            demand(_URI.match(e["kind"]) is not None, "UNKNOWN_UNNAMESPACED_EVENT")
            withdrawn = withdrawal_at.get(e["eventDigest"])
            if withdrawn is not None and withdrawn == decision_id and (blocked_at is None or blocked_at > decided_at[withdrawn]):
                state, blocked_at = "REDECIDE", None
            else:
                state = "INDETERMINATE"
                if blocked_at is None:
                    blocked_at = index
        else:
            obj = objects.get(e["objectId"])
            demand(obj is not None and obj == (e["kind"], e["recordedAt"], e["eventDigest"]) and e["objectId"] not in seen_objects, "HISTORY_OBJECT_MISMATCH")
            seen_objects.add(e["objectId"])
            if not threaded and state != "INDETERMINATE":
                if e["kind"] == "AGREEMENT":
                    party = next(a["party"] for a in record["agreements"] if a["id"] == e["objectId"])
                    demand(state == "OPEN" and party not in agreed, "AGREEMENT_SEQUENCE_INVALID")
                    agreed.add(party)
                    if len(agreed) == 2:
                        state = "AGREED"
                elif e["kind"] == "DELIVERY":
                    demand(state in ("AGREED", "SUBMITTED", "CHANGES_REQUESTED", "AWAITING_EVIDENCE"), "DELIVERY_SEQUENCE_INVALID")
                    demand(deliveries[e["objectId"]]["respondsToDecisionId"] == decision_id, "DELIVERY_RESPONSE_MISMATCH")
                    delivery_id, state = e["objectId"], "SUBMITTED"
                elif e["kind"] == "EVALUATION":
                    demand(state in ("SUBMITTED", "REDECIDE") and decisions[e["objectId"]]["deliveryId"] == delivery_id, "EVALUATION_SEQUENCE_INVALID")
                else:
                    d = decisions[e["objectId"]]
                    demand(state in ("SUBMITTED", "REDECIDE") and d["deliveryId"] == delivery_id, "DECISION_SEQUENCE_INVALID")
                    decision_id, state = e["objectId"], NEXT_STATE[d["action"]]
                    decided_at[decision_id] = index
        seen.add(e["id"])
        seen.add(e["eventDigest"])
        last_at, previous = e["recordedAt"], e["eventDigest"]
    if state == "REDECIDE":
        state = "INDETERMINATE"
    threads = _participation.threaded_history(record, rule, obligations, deliveries, decisions, demand) if threaded else None
    if threads is not None:
        state, delivery_id, decision_id = threads["state"], threads["deliveryId"], threads["decisionId"]
    demand(len(seen_objects) == len(objects), "HISTORY_COVERAGE_INCOMPLETE")
    current = record["current"]
    demand(current["state"] == state and current["deliveryId"] == delivery_id and current["decisionId"] == decision_id
           and canonical(record.get("obligationStates")) == canonical(threads["statuses"] if threads is not None and obligations is not None else None), "CURRENT_STATE_MISMATCH")

    def thread_of(delivery):
        return next(((k, t) for k, t in threads["threads"].items() if t["deliveryId"] == delivery), None)
    # A no-decision record: no decision on the current delivery as of a time after the review deadline and after
    # every recorded event, and the not-acceptance limitation listed exactly when the statement is present.
    none = record.get("noDecision")
    if none is not None:
        require_time(none["reviewDeadline"])
        require_time(none["asOf"])
        if threads is not None:
            found = thread_of(none["deliveryId"])
            ok = found is not None and found[1]["state"] == "SUBMITTED" and threads["state"] != "INDETERMINATE" and (
                obligations is None or obligations[found[0]]["window"]["reviewBy"] == none["reviewDeadline"])
        else:
            ok = state == "SUBMITTED" and none["deliveryId"] == delivery_id
        demand(ok and none["reviewDeadline"] < none["asOf"] and none["asOf"] >= last_at
               and none["asOf"] <= issued_at, "INVALID_NO_DECISION_STATEMENT")
    demand((NO_DECISION_LIMITATION in record.get("limitations", [])) == (none is not None), "INVALID_NO_DECISION_STATEMENT")
    # A non-delivery record: both parties agreed, nothing was delivered, the agreed deadline passed before the stated time, and the
    # no-fault limitation listed exactly when the statement is present.
    missing = record.get("nonDelivery")
    if missing is not None:
        require_time(missing["deadline"])
        require_time(missing["asOf"])
        if obligations is not None:
            window = obligations.get(missing.get("obligation"), {}).get("window")
            thread = threads["threads"].get(missing.get("obligation", ""))
            ok = window is not None and window["dueAt"] == missing["deadline"] and thread is not None and thread["deliveryId"] is None and state not in ("OPEN", "INDETERMINATE")
        else:
            ok = "obligation" not in missing and state == "AGREED" and not record["deliveries"]
        demand(ok and missing["deadline"] < missing["asOf"] and missing["asOf"] >= last_at
               and missing["asOf"] <= issued_at, "INVALID_NON_DELIVERY_STATEMENT")
    demand((NON_DELIVERY_LIMITATION in record.get("limitations", [])) == (missing is not None), "INVALID_NON_DELIVERY_STATEMENT")
    check_termination_notices(record, issued_at)
    check_late_decisions(record, obligations)
    check_late_deliveries(record, obligations)
    device_signatures(record)
    agent_signatures(record)
    agent_decisions(record)
    check_file_match(record)
    actor_requirement_status(record)
    # Decision standing (RECORD_13 limitations): stated only where a decision is followed by an issuer-namespaced step, and at most
    # one party's concern is stated open.
    limitations = record.get("limitations", [])
    contested = [c for c in DECISION_CONTESTED_LIMITATIONS if c in limitations]
    if contested or DECISION_WITHDRAWN_LIMITATION in limitations:
        kinds = [e["kind"] for e in record["history"]]
        decided = kinds.index("DECISION") if "DECISION" in kinds else -1
        demand(len(contested) <= 1 and decided >= 0 and any(k not in KNOWN_KINDS for k in kinds[decided + 1:]), "INVALID_DECISION_STANDING")
    if record["schema"] == RECORD_13:
        check_contests(record, issued_at)
        check_withdrawals(record)
    return state, state == "CONFORM" and (threads["agreed"] if threads is not None else len(agreed) == 2), threads["pending"] if threads is not None else []


def check_withdrawals(record):
    """W4 (TypeScript: checkWithdrawals): each withdrawal names a recorded decision once, at an issuer-namespaced step at or after
    it; with the member present, DECISION_WITHDRAWN is listed exactly when the current decision is a withdrawn one."""
    withdrawals = record.get("withdrawals")
    if withdrawals is None:
        return
    steps = {h["eventDigest"]: h["recordedAt"] for h in record["history"] if h["kind"] not in KNOWN_KINDS}
    ids, digests = set(), set()
    for w in withdrawals:
        require_time(w["recordedAt"])
        decision = next((d for d in record["decisions"] if d["reference"]["id"] == w["decisionId"] and d.get("purpose") != "EVALUATION"), None)
        demand(decision is not None and w["decisionId"] not in ids and w["eventDigest"] not in digests and steps.get(w["eventDigest"]) == w["recordedAt"]
               and w["recordedAt"] >= decision["recordedAt"], "INVALID_DECISION_STANDING")
        ids.add(w["decisionId"])
        digests.add(w["eventDigest"])
    demand((DECISION_WITHDRAWN_LIMITATION in record.get("limitations", [])) == (record["current"]["decisionId"] in ids), "INVALID_DECISION_STANDING")


def check_contests(record, issued_at):
    """S44 (TypeScript: checkContests): each contest names a recorded decision and an issuer-namespaced step, closes at most once
    later, and a party's DECISION_CONTESTED_BY_* limitation is listed exactly when that party has an open contest."""
    contests, limitations = record.get("contests") or [], record.get("limitations", [])
    steps = {h["eventDigest"] for h in record["history"] if h["kind"] not in KNOWN_KINDS}
    ids = set()
    for c in contests:
        decision = next((d for d in record["decisions"] if d["reference"]["id"] == c["decisionId"] and d.get("purpose") != "EVALUATION"), None)
        require_time(c["recordedAt"])
        if c["closedAt"] is not None:
            require_time(c["closedAt"])
        demand(c["id"] not in ids and decision is not None and decision["recordedAt"] <= c["recordedAt"] <= issued_at and c["eventDigest"] in steps
               and all(any(k["criterionId"] == i for k in decision["criteria"]) for i in c["criteria"])
               and (c["closedAt"] is None or c["recordedAt"] <= c["closedAt"] <= issued_at), "INVALID_DECISION_STANDING")
        ids.add(c["id"])
    for party, code in (("FIRST_PARTY", "DECISION_CONTESTED_BY_FIRST_PARTY"), ("SECOND_PARTY", "DECISION_CONTESTED_BY_SECOND_PARTY")):
        demand((code in limitations) == any(c["by"] == party and c["closedAt"] is None for c in contests), "INVALID_DECISION_STANDING")


def critical_manifest(value, path=""):
    """Every nonempty `critical` list with its JSON Pointer, in document order with members in canonical order."""
    found = []
    if isinstance(value, dict):
        if isinstance(value.get("critical"), list) and value["critical"]:
            found.append({"path": path or "/", "keys": list(value["critical"])})
        for key in sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass")):
            found.extend(critical_manifest(value[key], path + "/" + key.replace("~", "~0").replace("/", "~1")))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(critical_manifest(item, "%s/%d" % (path, index)))
    return found


def verify_record_jwt(presentation, keys, full, handlers):
    """Authenticate the issuer-signed JWT, resolve disclosures and validate the visible or complete Record."""
    jwt, disclosures, jws = parse_presentation(presentation)
    if jws is not None:
        headers, payload, keys.issuer_signatures = verify_general_jws(jws, keys)
    else:
        header, payload = verify_compact_jwt(jwt, keys, True)
        headers = [header]
    # S21: a current record may use the SD-JWT VC typ; every header of a JSON-serialized record names the same one.
    typ = headers[0].get("typ")
    demand(all(h.get("typ") == typ for h in headers)
           and (typ == RECORD_TYP or (typ == VC_RECORD_TYP and isinstance(payload, dict) and payload.get("schema") == RECORD_13)), "UNSUPPORTED_SD_JWT_TYPE")
    demand(payload.get("_sd_alg") == "sha-256", "UNSUPPORTED_SD_ALGORITHM")
    value, disclosed, total, missing = resolve_disclosures(payload, disclosures)
    if payload.get("schema") == RECORD_13:
        scoped = any(h["kid"].startswith(_standing.RECORD_KEY_PREFIX) for h in headers)
        if scoped and ("status" in payload or "supersedes" in payload):
            demand("standingProof" in payload, "INVALID_SUPERSEDES")
        if scoped or "standingProof" in payload or "standingProof" in value:
            # The same facts must be visible before and after resolving any subset of disclosures.
            demand("_sd" not in payload and all(same(value.get(k), payload.get(k)) for k in ("standingProof", "status", "supersedes")),
                   "INVALID_SUPERSEDES")
    demand(not (full and missing), "INCOMPLETE_DISCLOSURE_SET")
    identity = value.get("identity") if isinstance(value.get("identity"), dict) else {}
    demand(value.get("iss") == identity.get("issuer"), "ISSUER_IDENTIFIER_MISMATCH")
    issuance = value.get("issuance") if isinstance(value.get("issuance"), dict) else {}
    issued_ms = epoch_ms(issuance.get("issuedAt"))
    demand(value.get("schema") in (RECORD_10,) + SUPPLEMENTED and issued_ms is not None and value["iat"] == issued_ms / 1000
           and not isinstance(value.get("disclosureCount"), bool) and value.get("disclosureCount") == total, "RECORD_ENVELOPE_MISMATCH")
    # S21: `vct` and `sub` exactly in the SD-JWT VC form (typ dc+sd-jwt, current records only); `sub` names the record.
    vc_form = typ == VC_RECORD_TYP
    demand(not (vc_form and "vct" in value and value["vct"] != RECORD_VCT), "UNSUPPORTED_SD_JWT_TYPE")
    demand(vc_form == ("vct" in value) and vc_form == ("sub" in value) and (not vc_form or value["sub"] == identity.get("resultId")), "RECORD_ENVELOPE_MISMATCH")
    _modules.check_declared(value, value.get("schema") == RECORD_13, demand)
    manifest = value.get("criticalManifest")
    demand(isinstance(manifest, list) and all(isinstance(m, dict) and isinstance(m.get("path"), str) and isinstance(m.get("keys"), list) for m in manifest), "CRITICAL_MANIFEST_INVALID")
    for item in manifest:
        for name in item["keys"]:
            demand(isinstance(name, str), "UNSUPPORTED_CRITICAL_EXTENSION")
            error = _modules.critical_extension_error(value.get("schema") == RECORD_13, name, name in handlers)
            demand(error is None, error)
    record = {k: v for k, v in value.items() if k not in ("iss", "iat", "vct", "sub", "disclosureCount", "criticalManifest")}
    check_schema(record, PARTIAL_SCHEMAS[record["schema"]])
    _modules.check_members(record, record["schema"] == RECORD_13, demand)
    _standing.check_supersedes(record, demand)
    _references.check_references(record, demand)
    require_time(record["issuance"]["issuedAt"])
    for row in record["agreements"] + record["deliveries"] + record["decisions"] + record["history"]:
        require_time(row["recordedAt"])
    if missing:
        return record, disclosed, total, "NOT_ESTABLISHED", []
    demand(same(critical_manifest(record), manifest), "CRITICAL_MANIFEST_INVALID")
    _state, complete, pending = validate_record(record, handlers)
    return record, disclosed, total, "COMPLETE" if complete else "NOT_COMPLETE", pending


# ---------- origin evidence: TSTO/00 and JEP Core 0.7 events under Binding/02 ----------
def _text(value):
    return isinstance(value, str) and len(value) > 0


def _exact(value, required, optional=()):
    return isinstance(value, dict) and all(k in value for k in required) and all(k in required or k in optional for k in value)


_ABS_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:\S*\Z", re.ASCII)
_TSTO_DIGEST = re.compile(r"sha-256:[A-Za-z0-9_-]{43}\Z", re.ASCII)
_INSTANT = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-](\d{2}):(\d{2}))\Z", re.ASCII | re.IGNORECASE)


def _uri(value):
    return _text(value) and _ABS_URI.match(value) is not None


def _immutable(value):
    return _exact(value, ("id", "digest")) and _uri(value["id"]) and isinstance(value["digest"], str) and _TSTO_DIGEST.match(value["digest"]) is not None


def _instant_ok(value):
    match = _INSTANT.match(value) if isinstance(value, str) else None
    if not match:
        return False
    try:
        datetime(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    except ValueError:
        return False
    return int(match.group(4)) < 24 and int(match.group(5)) < 60 and int(match.group(6)) < 60 \
        and int(match.group(7) or 0) < 24 and int(match.group(8) or 0) < 60


def _evidence_ref(value):
    return _exact(value, ("id", "kind", "digest", "observed_at"), ("media_type", "location")) and _uri(value["id"]) \
        and _text(value["kind"]) and isinstance(value["digest"], str) and _TSTO_DIGEST.match(value["digest"]) is not None \
        and _instant_ok(value["observed_at"]) and ("media_type" not in value or _text(value["media_type"])) \
        and ("location" not in value or _uri(value["location"]))


def binding_reference(event):
    """The TSTO reference of a JEP Core 0.7 event carrying the Binding/02 marker, or None (BINDING_02.md)."""
    ascii_id = lambda v: _text(v) and v.isascii()  # noqa: E731
    if not _exact(event, ("jep", "id", "verb", "who", "when", "what", "ref", "ext"), ("aud", "ext_crit", "sig")):
        return None
    if event["jep"] != "1" or not ascii_id(event["id"]) or not _text(event["who"]) or not is_integer(event["when"]) \
            or not isinstance(event["what"], dict) or not isinstance(event["ext"], dict) \
            or any(not k or not isinstance(v, dict) for k, v in event["ext"].items()):
        return None
    if "aud" in event and not _text(event["aud"]):
        return None
    if "ext_crit" in event and event["ext_crit"] != []:
        return None
    marker = event["ext"].get("jep-tsto.binding")
    if not _exact(marker, ("version", "spec")) or marker["version"] != "02" or marker["spec"] != "JEP-TSTO-Binding/02" \
            or "prooftask.binding" in event["ext"]:
        return None
    what = event["what"]
    if "reason" in what and not isinstance(what["reason"], str):
        return None
    if event["verb"] == "T":
        ref = event["ref"]
        if what.get("claim") != "tsto_termination" or not _text(what.get("termination_scope")) or "target" in what \
                or not _exact(ref, ("type", "value"), ("hash",)) or ref["type"] != "jep:event" \
                or not _exact(ref["value"], ("who", "id")) or not _text(ref["value"]["who"]) or not ascii_id(ref["value"]["id"]) \
                or ("hash" in ref and not (isinstance(ref["hash"], str) and _REF.match(ref["hash"]))):
            return None
        target = what.get("subject")
    else:
        if not _exact(event["ref"], ("type", "value")) or event["ref"]["type"] != "tsto:target-state-transition":
            return None
        target = event["ref"]["value"]
        verb = event["verb"]
        if verb == "J":
            if what.get("claim") != "tsto_judgment" or what.get("decision") not in ("propose", "accept", "reject", "reassess") \
                    or ("context" in what and not isinstance(what["context"], dict)):
                return None
        elif verb == "D":
            if what.get("claim") != "tsto_delegation" or not _text(what.get("delegatee")) or "scope" not in what:
                return None
        elif verb == "V":
            scope, evidence = what.get("verification_scope"), what.get("evidence")
            if what.get("claim") != "tsto_verification" or not isinstance(scope, list) or not scope or not all(_text(s) for s in scope) \
                    or len(set(scope)) != len(scope) or what.get("result") not in ("SATISFIED", "NOT_SATISFIED", "INDETERMINATE") \
                    or not _immutable(what.get("policy_ref")) or not isinstance(evidence, list) or not evidence \
                    or not all(_evidence_ref(x) for x in evidence) or ("observed_at" in what and not _instant_ok(what["observed_at"])):
                return None
        else:
            return None
    if not (_exact(target, ("kind", "type", "spec", "id", "digest")) and target["kind"] == "external_object"
            and target["type"] == "TargetStateTransition" and target["spec"] == "TSTO/00" and _uri(target["id"])
            and isinstance(target["digest"], str) and _TSTO_DIGEST.match(target["digest"])):
        return None
    return target


def _references_tsto(event, tsto):
    target = binding_reference(event)
    return target is not None and same(target, {"kind": "external_object", "type": "TargetStateTransition", "spec": "TSTO/00",
                                                 "id": tsto["id"], "digest": tsto["integrity"]["value"]})


def verify_origin(record, tsto, events, keys, *, native_sessions=False):
    """TSTO and JEP evidence of a full Package (conformity-record.md "Visible evidence", conformity-package.md)."""
    spec = record["specification"]
    integrity = tsto.get("integrity") if isinstance(tsto, dict) else None
    demand(isinstance(tsto, dict) and tsto.get("spec") == "TSTO/00" and tsto.get("type") == "TargetStateTransition"
           and isinstance(tsto.get("id"), str) and isinstance(integrity, dict) and integrity.get("alg") == "sha-256"
           and integrity.get("canonicalization") == "RFC8785", "TSTO_ORIGIN_EVIDENCE_INVALID")
    material = {k: v for k, v in tsto.items() if k != "integrity"}
    parameters = (tsto.get("verification") or {}).get("parameters") if isinstance(tsto.get("verification"), dict) else None
    demand(integrity.get("value") == "sha-256:" + b64url(hashlib.sha256(canonical_bytes(material)).digest())
           and isinstance(parameters, dict) and parameters.get("org.humanjudgment.specification-digest") == spec["reference"]["digest"],
           "TSTO_SPECIFICATION_BINDING_MISMATCH")
    demand(isinstance(tsto.get("subject"), dict) and tsto["subject"].get("id") == record["identity"]["resultId"], "TSTO_SUBJECT_BINDING_MISMATCH")
    claims = [{"op": "eq", "path": "/criteria/" + c["id"].replace("~", "~0").replace("/", "~1"), "value": c} for c in spec["criteria"]]
    demand(isinstance(tsto.get("profile"), dict) and tsto["profile"].get("id") == NATIVE_TSTO_PROFILE
           and isinstance(tsto.get("target"), dict) and same(tsto["target"].get("claims"), claims), "TSTO_TARGET_BINDING_MISMATCH")
    by_digest = {}
    for event in events:
        by_digest[json_digest(event)] = event
    demand(len(by_digest) == len(events), "JEP_ORIGIN_EVIDENCE_INVALID")
    accounted = {}
    decisions = {d["reference"]["id"]: d for d in record["decisions"]}
    deliveries = {d["reference"]["id"]: d for d in record["deliveries"]}
    agreements = {a["id"]: a for a in record["agreements"]}
    for h in record["history"]:
        event = by_digest.get(h["eventDigest"])
        demand(event is not None and _references_tsto(event, tsto), "JEP_ORIGIN_EVIDENCE_INVALID")
        obj = agreements.get(h["objectId"]) or deliveries.get(h["objectId"]) or decisions.get(h["objectId"])
        if native_sessions and h["kind"] == "https://prooftask.com/ns/events/confirmation-state":
            from ._sessions import check_concern_history
            check_concern_history(h, event, record)
            accounted[h["eventDigest"]] = h["recordedAt"]
            continue
        if h["kind"] not in KNOWN_KINDS and record["schema"] == RECORD_13 and isinstance(event.get("ext"), dict) \
                and "org.humanjudgment.record-binding" not in event["ext"]:
            # RECORD_13: an issuer-namespaced history step is an issuer workflow event without a record binding; it is
            # bound by its history entry (id and time) and authenticated below like every event.
            demand(event.get("id") == h["id"] and is_integer(event.get("when")) and event["when"] == epoch_ms(h["recordedAt"]) // 1000
                   and h["eventDigest"] not in accounted, "JEP_ORIGIN_EVIDENCE_INVALID")
            accounted[h["eventDigest"]] = h["recordedAt"]
            continue
        binding = event["ext"].get("org.humanjudgment.record-binding")
        demand(isinstance(binding, dict) and binding.get("objectId") == h["objectId"]
               and binding.get("specificationDigest") == spec["reference"]["digest"] and event["id"] == h["id"]
               and event["when"] == epoch_ms(h["recordedAt"]) // 1000 and (obj is None or event["who"] == obj["actor"]["id"]),
               "JEP_ORIGIN_EVIDENCE_INVALID")
        decision, delivery, agreement = decisions.get(h["objectId"]), deliveries.get(h["objectId"]), agreements.get(h["objectId"])
        expected = (decision or delivery or {}).get("reference", {}).get("digest") or spec["reference"]["digest"]
        demand(binding.get("objectDigest") == expected, "JEP_RECORD_BINDING_MISMATCH")
        what = event["what"]
        if decision is not None:
            demand(event["verb"] == decision["verb"], "JEP_JUDGMENT_KIND_MISMATCH")
            if decision["verb"] == "J":
                demand(what.get("decision") == {"ACCEPT": "accept", "REJECT": "reject", "REQUEST_CHANGES": "reassess",
                                                "REQUEST_EVIDENCE": "reassess"}.get(decision["action"]), "JEP_JUDGMENT_KIND_MISMATCH")
            else:
                outcomes = [c["outcome"] for c in decision["criteria"]]
                result = "NOT_SATISFIED" if "NONCONFORM" in outcomes else "SATISFIED" if all(o == "CONFORM" for o in outcomes) else "INDETERMINATE"
                demand(what.get("result") == result and same(what.get("policy_ref"), tsto["verification"].get("policy")), "JEP_VERIFICATION_BINDING_MISMATCH")
        elif h["kind"] in ("AGREEMENT", "DELIVERY"):
            demand(event["verb"] == "J", "JEP_JUDGMENT_KIND_MISMATCH")
        if agreement is not None:
            # Participation module (S40): the first recorded agreement proposes, every other party's agreement accepts.
            proposer = record["agreements"][0] is agreement if "participation" in record["specification"] else agreement["party"] == "SECOND_PARTY"
            demand(what.get("decision") == ("propose" if proposer else "accept"), "JEP_JUDGMENT_KIND_MISMATCH")
        if delivery is not None:
            demand(what.get("decision") == "propose", "JEP_JUDGMENT_KIND_MISMATCH")
        accounted[h["eventDigest"]] = h["recordedAt"]
    # W1: each termination notice and response names one committed event without a record binding, at its stated time.
    for n in record.get("terminationNotices") or []:
        for statement, event_id in [(n, n["id"])] + ([(n["response"], None)] if n.get("response") else []):
            event = by_digest.get(statement["eventDigest"])
            seen = accounted.get(statement["eventDigest"])
            demand(isinstance(event, dict) and isinstance(event.get("ext"), dict) and "org.humanjudgment.record-binding" not in event["ext"]
                   and (event_id is None or event.get("id") == event_id) and is_integer(event.get("when"))
                   and event["when"] == epoch_ms(statement["recordedAt"]) // 1000 and seen in (None, statement["recordedAt"]), "JEP_ORIGIN_EVIDENCE_INVALID")
            accounted[statement["eventDigest"]] = statement["recordedAt"]
    auxiliary = 0
    if "limitations" in record:
        # Package supplement 1.1: a neutral reader authenticates unbound supplementary events without interpreting them.
        for digest, event in by_digest.items():
            if digest not in accounted and isinstance(event, dict) and isinstance(event.get("ext"), dict) \
                    and "org.humanjudgment.record-binding" not in event["ext"] and is_integer(event.get("when")):
                accounted[digest] = time_of_ms(int(event["when"]) * 1000)
                auxiliary += 1
    demand(len(accounted) == len(events), "JEP_ORIGIN_EVIDENCE_INVALID")
    identifiers = set()
    for digest, recorded_at in accounted.items():
        require_time(recorded_at)
        demand(recorded_at <= record["issuance"]["issuedAt"], "JEP_ORIGIN_EVIDENCE_INVALID")
        event = by_digest[digest]
        demand(_references_tsto(event, tsto) and isinstance(event["id"], str) and event["id"] not in identifiers
               and _text(event["who"]) and event["when"] == epoch_ms(recorded_at) // 1000, "JEP_ORIGIN_EVIDENCE_INVALID")
        identifiers.add(event["id"])
        sig = event.get("sig")
        pieces = sig.split(".") if isinstance(sig, str) else []
        demand(len(pieces) == 3 and pieces[1] == "", "JEP_SIGNATURE_INVALID")
        try:
            header_bytes = b64url_decode(pieces[0])
            demand(len(header_bytes) <= 4096, "JEP_SIGNATURE_INVALID")
            header = parse_bytes(header_bytes)
            signature = b64url_decode(pieces[2])
        except (Fail, InputError):
            raise Fail("JEP_SIGNATURE_INVALID")
        demand(isinstance(header, dict) and header.get("alg") == "Ed25519" and isinstance(header.get("kid"), str)
               and header.get("typ", "JEP") == "JEP" and set(header) <= {"alg", "kid", "typ"}, "JEP_SIGNATURE_INVALID")
        unsigned = {k: v for k, v in event.items() if k != "sig"}
        demand(len(signature) == 64, "JEP_SIGNATURE_INVALID")
        public_key = keys.key(record["identity"]["issuer"], header["kid"], recorded_at)
        signing_input = (pieces[0] + "." + b64url(canonical_bytes(unsigned))).encode("ascii")
        demand(_ed25519.verify(public_key, signing_input, signature), "JEP_SIGNATURE_INVALID")
    return auxiliary


# ---------- Package ----------
def safe_path(path):
    return isinstance(path, str) and 0 < len(path) < 1024 and not path.startswith("/") and "\\" not in path \
        and all(part not in ("", ".", "..") for part in path.split("/"))


def _file_bytes(entry):
    demand(isinstance(entry, dict) and entry.get("encoding") == "base64url" and isinstance(entry.get("data"), str), "PACKAGE_CONTENT_MISMATCH")
    return b64url_decode(entry["data"], allow_empty=True)


def _leaks(value, depth=0):
    """TSTO or JEP event content anywhere, including inside JSON-looking strings (partial presentations)."""
    if depth > 64:
        return True
    if isinstance(value, str) and re.match(r"\s*[\[{\"]", value):
        try:
            return _leaks(parse_text(value), depth + 1)
        except InputError:
            return True
    if isinstance(value, dict):
        if value.get("spec") == "TSTO/00" or (value.get("jep") == "1" and "who" in value):
            return True
        return any(_leaks(v, depth + 1) for v in value.values())
    if isinstance(value, list):
        return any(_leaks(v, depth + 1) for v in value)
    return False


def reporter_statements(record, files):
    """Record 1.3 package supplement (conformity-record-1.3.md, "Reporter statements in a Package"). A statement under
    reports/ is accepted when it names an object whose actor the record attributes to the same reporter and its Ed25519
    signature over the canonical JSON of `statement` verifies under the key it carries. It never changes the verdict."""
    if record["schema"] != RECORD_13:
        return []
    attributed = {}

    def add(object_id, actor):
        if isinstance(actor, dict) and actor.get("attribution", {}).get("basis") == "REPORTER_ASSERTION":
            digests = {i.get("value") for i in actor.get("identifiers", []) if isinstance(i, dict) and i.get("scheme") == REPORTER_STATEMENT_SCHEME}
            attributed[object_id] = (actor["attribution"]["reporter"], digests)
    for o in record["agreements"]:
        add(o["id"], o.get("actor"))
    for o in record["deliveries"] + record["decisions"]:
        add(o["reference"]["id"], o.get("actor"))
    found = []
    for path in sorted((p for p in files if p.startswith("reports/")), key=lambda p: p.encode("utf-16-be")):
        try:
            entry = files[path]
            data = _file_bytes(entry)
            if entry.get("mediaType") != "application/json" or "sha256:" + sha256_hex(data) != entry.get("sha256"):
                continue
            v = parse_bytes(data)
            if not isinstance(v, dict) or sorted(v) != ["kid", "objectId", "publicKey", "reporter", "signature", "statement"]:
                continue
            target = attributed.get(v["objectId"]) if isinstance(v["objectId"], str) else None
            if target is None or target[0] != v["reporter"] or "sha256:" + sha256_hex(canonical_bytes(v["statement"])) not in target[1] \
                    or not isinstance(v["kid"], str) or not 0 < len(v["kid"]) <= 200 or not isinstance(v["publicKey"], str) \
                    or not isinstance(v["signature"], str) or not isinstance(v["statement"], dict):
                continue
            key, signature = b64url_decode(v["publicKey"]), b64url_decode(v["signature"])
            if len(key) != 32 or len(signature) != 64 or not _ed25519.verify(key, canonical_bytes(v["statement"]), signature):
                continue
            found.append({"path": path, "objectId": v["objectId"], "reporter": v["reporter"], "kid": v["kid"], "publicKey": v["publicKey"]})
        except (Fail, InputError, ValueError):
            continue
    return found


PARTY_VALIDATION_INDEX, PARTY_VALIDATION_PREFIX = "evidence/party-validation.json", "evidence/party/"
PARTY_VALIDATION_SCHEMA = "https://humanjudgment.org/ns/conformity-party-validation/1.3"
_PARTY_MATERIAL_KINDS = ("CERTIFICATE", "OCSP_RESPONSE", "CRL", "TRUST_LIST", "MEMBER_LIST")


def _party_material_path(path):
    return path == PARTY_VALIDATION_INDEX or path.startswith(PARTY_VALIDATION_PREFIX)


def party_validation(record, files):
    """Signing module, "Validation material" (TypeScript: partyValidation). None without an index; otherwise the accepted
    paths and the supplied (evidenceRef, kind, digest) keys. Unsigned and self-authenticating; never changes the verdict."""
    index = files.get(PARTY_VALIDATION_INDEX)
    if index is None or record["schema"] != RECORD_13:
        return None
    named = set()
    for row in record["deliveries"] + record["decisions"]:
        for s in row.get("partySignatures", []):
            for kind, digest in _party_signing.validation_material_named(s):
                named.add((s["evidenceRef"], kind, digest))
    paths, supplied = [], set()
    try:
        data = _file_bytes(index)
        v = parse_bytes(data) if index.get("mediaType") == "application/json" and "sha256:" + sha256_hex(data) == index.get("sha256") else None
        if not isinstance(v, dict) or sorted(v) != ["items", "schema"] or v["schema"] != PARTY_VALIDATION_SCHEMA \
                or not isinstance(v["items"], list) or len(v["items"]) > 256:
            return paths, supplied
        paths.append(PARTY_VALIDATION_INDEX)
        for item in v["items"]:
            if not isinstance(item, dict) or sorted(item) != ["digest", "evidenceRef", "kind", "path"]:
                continue
            path, kind, ref, digest = item["path"], item["kind"], item["evidenceRef"], item["digest"]
            if not isinstance(path, str) or not path.startswith(PARTY_VALIDATION_PREFIX) or kind not in _PARTY_MATERIAL_KINDS \
                    or not isinstance(ref, str) or not isinstance(digest, str) or (ref, kind, digest) not in named:
                continue
            entry = files.get(path)
            if entry is None or not isinstance(entry.get("data"), str) or len(entry["data"]) > -(-1024 * 1024 * 4 // 3) or entry.get("sha256") != digest:
                continue
            try:
                content = _file_bytes(entry)
            except (Fail, InputError, ValueError):
                continue
            if len(content) > 1024 * 1024 or "sha256:" + sha256_hex(content) != digest:
                continue
            paths.append(path)
            supplied.add((ref, kind, digest))
    except (Fail, InputError, ValueError):
        pass
    return paths, supplied


def credentials_with_material(record, supplied):
    """Report credentials; with a validation index each entry adds `material` (TypeScript: credentialsWithMaterial)."""
    report = _party_signing.credentials_report(record)
    if supplied is None or "credentials" not in report:
        return report
    signatures = {}
    for row in record["deliveries"] + record["decisions"]:
        for s in row.get("partySignatures", []):
            signatures[(row["reference"]["id"], s["party"], s["act"])] = s
    out = []
    for c in report["credentials"]:
        s = signatures[(c["objectId"], c["party"], c["act"])]
        named = _party_signing.validation_material_named(s)
        has = [(s["evidenceRef"], kind, digest) in supplied for kind, digest in named]
        out.append(dict(c, material={"supplied": [k for (k, _), h in zip(named, has) if h], "missing": [k for (k, _), h in zip(named, has) if not h]}))
    return {"credentials": out}


def delegated_acts(record):
    """The delegated acts of a 1.3 record, in agreement, delivery and decision order (TypeScript: delegatedActs)."""
    if record["schema"] != RECORD_13:
        return []
    objects = [(o["id"], o) for o in record["agreements"]] + [(o["reference"]["id"], o) for o in record["deliveries"] + record["decisions"]]
    return [(object_id, o["recordedAt"], o["actor"]["delegation"]) for object_id, o in objects
            if isinstance(o.get("actor"), dict) and o["actor"].get("delegation")]


_GRANT_KEYS = ["actions", "agent", "approvedAt", "id", "principal", "scope", "validFrom", "validUntil"]


def grant_statements(record, files, trust):
    """The delegation module, "Grant statements" (TypeScript: grantStatements). grants/<name>.json is {grant, kid,
    signature}: the issuer's Ed25519 signature over the canonical JSON of `grant` under a trusted issuer key valid at
    issuance, whose digest the delegated act commits to. It never changes the verdict; a failing file stays uncommitted."""
    acts = delegated_acts(record)
    verified, paths = set(), []
    if not acts:
        return paths, verified
    for path in sorted((p for p in files if p.startswith("grants/")), key=lambda p: p.encode("utf-16-be")):
        try:
            entry = files[path]
            data = _file_bytes(entry)
            if entry.get("mediaType") != "application/json" or "sha256:" + sha256_hex(data) != entry.get("sha256"):
                continue
            v = parse_bytes(data)
            if not isinstance(v, dict) or sorted(v) != ["grant", "kid", "signature"]:
                continue
            grant, kid, signature = v["grant"], v["kid"], v["signature"]
            if not isinstance(grant, dict) or not isinstance(kid, str) or not 0 < len(kid) <= 200 or not isinstance(signature, str):
                continue
            agent, actions = grant.get("agent"), grant.get("actions")
            times = [grant.get("approvedAt"), grant.get("validFrom"), grant.get("validUntil")] + ([grant["revokedAt"]] if "revokedAt" in grant else [])
            if sorted(k for k in grant if k != "revokedAt") != _GRANT_KEYS or not isinstance(agent, dict) or sorted(agent) != ["id", "name"] \
                    or not isinstance(agent["id"], str) or not agent["id"] or not isinstance(agent["name"], str) or not agent["name"] \
                    or not isinstance(actions, list) or not 0 < len(actions) <= 100 or not all(isinstance(a, str) and 0 < len(a) <= 200 for a in actions) \
                    or not all(canonical_time(t) for t in times):
                continue
            committed = "sha256:" + sha256_hex(canonical_bytes(grant))
            matching = [object_id for object_id, at, d in acts if d.get("grant") == committed and d["id"] == grant["id"] and d["principal"] == grant["principal"]
                        and d["scope"] == grant["scope"] and d["validFrom"] == grant["validFrom"] and d["validUntil"] == grant["validUntil"]
                        and ("revokedAt" not in grant or at < grant["revokedAt"])]
            if not matching:
                continue
            raw = b64url_decode(signature)
            key = KeyPolicy(trust).key(record["identity"]["issuer"], kid, record["issuance"]["issuedAt"])
            if len(raw) != 64 or not _ed25519.verify(key, canonical_bytes(grant), raw):
                continue
            verified.update(matching)
            paths.append(path)
        except (Fail, InputError, ValueError):
            continue
    return paths, verified


def delegations_member(record, verified):
    """Report 1.3 `delegations`: each delegated act and whether its grant statement was supplied and verified."""
    acts = delegated_acts(record)
    if not acts:
        return {}
    return {"delegations": [{"objectId": object_id, "id": d["id"], "scope": d["scope"], "grant": "VERIFIED" if object_id in verified else "NOT_SUPPLIED"}
                            for object_id, _, d in acts]}


RECORD_FILES = {"record.sd-jwt": "application/sd-jwt", "record.sd-jwt.json": "application/sd-jwt+json"}
PROJECTION_PATH = "projection/record.json"
PROJECTION_NOTICE = "NON_NORMATIVE \u2014 verify record.sd-jwt"


def projection_matches(entry, record):
    """The optional decoded copy of a current record is accepted only when it equals the verified decoded record."""
    if entry is None or entry.get("mediaType") != "application/json":
        return False
    try:
        data = _file_bytes(entry)
        if "sha256:" + sha256_hex(data) != entry.get("sha256"):
            return False
        value = parse_bytes(data)
    except (Fail, InputError, ValueError):
        return False
    return isinstance(value, dict) and set(value) == {"projection", "record"} and value["projection"] == PROJECTION_NOTICE \
        and canonical(value["record"]) == canonical(record)


def verify_package(package, trust, handlers, anchor_trust=None, *, inspect_sessions=False, result_file=None):
    demand(isinstance(package, dict) and set(package) == {"schema", "files"} and isinstance(package["files"], list)
           and len(package["files"]) <= 10000, "INVALID_PACKAGE")
    files = {}
    for entry in package["files"]:
        demand(isinstance(entry, dict) and safe_path(entry.get("path")) and entry["path"] not in files, "PACKAGE_CONTENT_MISMATCH")
        files[entry["path"]] = entry
    # A Package carries exactly one record file: the compact SD-JWT or (S11, dual-signed) the SD-JWT JSON serialization.
    record_paths = [p for p in RECORD_FILES if p in files]
    demand(len(record_paths) == 1, "PACKAGE_CONTENT_MISMATCH")
    record_path = record_paths[0]
    record_file = files[record_path]
    presentation = decode_utf8(_file_bytes(record_file))
    keys = KeyPolicy(trust, weigh_revoked=True)
    record, disclosed, total, closure, pending = verify_record_jwt(presentation, keys, True, handlers)
    supplemented = record["schema"] in SUPPLEMENTED
    demand(supplemented or not keys.revoked_uses, "ISSUER_KEY_NOT_VALID_AT_ISSUANCE")
    accepted = {record_path}

    def check(commitment):
        entry = files.get(commitment["path"])
        demand(entry is not None and entry.get("mediaType") == commitment["mediaType"] and entry.get("sha256") == commitment["sha256"]
               and "sha256:" + sha256_hex(_file_bytes(entry)) == commitment["sha256"], "PACKAGE_CONTENT_MISMATCH")
        accepted.add(commitment["path"])
        return _file_bytes(entry)

    demand(record_file.get("mediaType") == RECORD_FILES[record_path] and presentation.lstrip().startswith("{") == (record_path == "record.sd-jwt.json")
           and "sha256:" + sha256_hex(_file_bytes(record_file)) == record_file.get("sha256"), "PACKAGE_CONTENT_MISMATCH")
    commitments = record["commitments"]
    tsto_bytes = check(commitments["tsto"])
    event_bytes = [check(c) for c in commitments["jepEvents"]]
    manifest = parse_bytes(check(commitments["attachmentManifest"]))
    demand(isinstance(manifest, list), "PACKAGE_CONTENT_MISMATCH")
    seen = set()
    for entry in manifest:
        demand(isinstance(entry, dict) and safe_path(entry.get("path")) and entry["path"].startswith("attachments/")
               and entry["path"] not in seen and isinstance(entry.get("mediaType"), str) and isinstance(entry.get("sha256"), str), "PACKAGE_CONTENT_MISMATCH")
        seen.add(entry["path"])
        check(entry)
    tsto, events = parse_bytes(tsto_bytes), [parse_bytes(b) for b in event_bytes]
    origin_keys = keys if supplemented else KeyPolicy(trust)
    auxiliary = verify_origin(record, tsto, events, origin_keys, native_sessions=inspect_sessions)
    anchors, anchor_reasons, typed = None, [], False
    if supplemented and (_anchors.selected_time(record) or any(path.startswith("evidence/") and not _party_material_path(path) for path in files)):
        def read_evidence(path, limit):
            entry = files.get(path)
            if entry is None:
                raise FileNotFoundError(path)
            if not isinstance(entry.get("data"), str) or len(entry["data"]) > (4 * limit + 2) // 3:
                raise ValueError("missing or oversized evidence")
            try:
                data = _file_bytes(entry)
            except Fail as error:
                raise ValueError("invalid evidence encoding") from error
            if len(data) > limit or "sha256:" + sha256_hex(data) != entry.get("sha256"):
                raise ValueError("invalid evidence digest")
            return data

        anchors, anchor_reasons, paths, typed = _anchors.verify_anchors(parse_presentation(presentation)[0], record, events, read_evidence, anchor_trust)
        accepted.update(paths & files.keys())
    statements = reporter_statements(record, files)
    accepted.update(s["path"] for s in statements)
    grant_paths, granted = grant_statements(record, files, trust)
    agent_signed = agent_signatures(record, agent_grant_files(record, files)) if _agent_signature.uses(record) else None
    accepted.update(grant_paths)
    # A person-signed grant is a committed file when it covers an act of this record.
    accepted.update(_agent_signature.GRANTS_PREFIX + x["grant"][7:] + ".json" for x in agent_signed or [] if x["authorization"] == "VERIFIED")
    material = party_validation(record, files)
    if material is not None:
        accepted.update(material[0])
    reference = record["specification"].get("legalContext", {}).get("jurisdictionProfile")
    profile_path = "profiles/jurisdiction.json"
    profile = None
    region_documents = {}
    if reference:
        profile = jurisdiction_profile(reference, files.get(profile_path))
        if profile_path in files:
            accepted.add(profile_path)
            region_documents[reference["digest"]] = parse_bytes(_file_bytes(files[profile_path]), max_bytes=65536)
    # Regional rule documents cited by requirement sources: optional; a supplied one must match its signed reference.
    for ref in _party_signing.regional_profiles(record):
        path = "profiles/regions/" + ref["digest"][len("sha256:"):] + ".json"
        if path not in files or ref["digest"] in region_documents:
            continue
        jurisdiction_profile(ref, files[path])
        region_documents[ref["digest"]] = parse_bytes(_file_bytes(files[path]), max_bytes=65536)
        accepted.add(path)
    cited = record["specification"].get("legalContext", {}).get("citedRules")
    if profile and cited:
        profile = dict(profile, citedRules=cited_rules_report(cited, reference, lambda d: region_documents.get(d)))
    if record["schema"] == RECORD_13 and projection_matches(files.get(PROJECTION_PATH), record):
        accepted.add(PROJECTION_PATH)
    # G3 (issuer profile): a translation file is covered only when its bytes match the signed commitment.
    for c in _translations.committed_translations(record):
        path = _translations.translation_path(c["sha256"])
        if _translations.translation_file_matches(files.get(path), c["sha256"]):
            accepted.add(path)
    ignored = [path for path in files if path not in accepted]
    uses = keys.revoked_uses + (origin_keys.revoked_uses if origin_keys is not keys else [])
    status, key_reasons = revoked_decision(uses, anchors["earliestIndependentTime"] if anchors else None)
    limitations = check_limitations(record)
    reporters = check_reporters(record)
    location, location_reasons = _references.data_location_report(record) if record["schema"] == RECORD_13 else ({}, [])
    reasons = _unique(["ACTOR_ATTRIBUTION_RECORDER_ASSERTION"] + limitations + location_reasons)
    if pending:
        reasons.append("DECISION_PARTY_MISSING")
    if any(h["kind"] not in KNOWN_KINDS for h in record["history"]):
        reasons.append("UNKNOWN_NAMESPACED_TRANSITION")
    if ignored:
        reasons.append("UNCOMMITTED_FILE")
    if auxiliary:
        reasons.append("JEP_AUXILIARY_NOT_INTERPRETED")
    report = {"schema": REPORT_13 if typed else REPORTS[record["schema"]], "issuer": record["identity"]["issuer"], "status": status,
              "closure": closure, "disclosures": {"disclosed": disclosed, "total": total}}
    if keys.issuer_signatures is not None:
        report["issuerSignatures"] = keys.issuer_signatures
    if "limitations" in record:
        report["limitations"] = limitations
    if reporters:
        report["reporters"] = reporters
    report.update(operation_attributions(record, True))
    if profile:
        report["jurisdictionProfile"] = profile
    report.update(_party_signing.party_signing_report(record))
    report.update(credentials_with_material(record, material[1] if material is not None else None))
    report.update(_party_signing.regions_report(record, lambda ref: region_documents.get(ref["digest"])))
    report.update(record_statement_members(record))
    report.update(location)
    if pending:
        report["pendingDecisions"] = pending
    if statements:
        report["reporterStatements"] = [{k: s[k] for k in ("objectId", "reporter", "kid", "publicKey")} for s in statements]
    report.update(delegations_member(record, granted))
    if agent_signed is not None:
        report["agentSignatures"] = agent_signed
    if anchors:
        report["anchors"] = anchors
    report.update({"reasons": reasons + anchor_reasons + key_reasons, "ignoredFiles": ignored, "commitments": commitments})
    if inspect_sessions:
        demand(status == "VERIFIED_WITH_LIMITATIONS", "PACKAGE_VERIFICATION_REQUIRED")
        from ._sessions import session_observations
        operations = [] if result_file is not None else None
        details = {"verification": report, "sessionObservations": session_observations(record, events, operations)}
        organizer = organizer_section(record)
        if organizer is not None:
            details["organizer"] = organizer
        if operations:
            details["operationEvidence"] = operations
        if result_file is not None:
            from ._sessions import PRIVATE_CONTENT
            if PRIVATE_CONTENT in record["extensions"] or "privateContentOpenings" in result_file:
                from ._private_content import opening_report
                details["privateContent"] = opening_report(record, tsto, events, result_file)
            from ._registration import registration_report
            checked = registration_report(record, parse_presentation(presentation)[0], result_file.get("registration"), "registration" in result_file,
                                          trust, anchor_trust)
            if checked is not None:
                snapshot = record["extensions"].get("com.prooftask.snapshot")
                issuance = snapshot.get("resultRecord") if isinstance(snapshot, dict) else None
                details["registrationExpected"] = checked["agreed"] and isinstance(issuance, dict) and issuance.get("state") == "ISSUED"
                details["registration"] = checked
        return details
    return report


def organizer_section(record):
    """The organizer section (docs/ORGANIZER.md) signed into the latest party act of a verified record: who arranged the
    agreement, what it did and "The organizer took part in no decision". None when the agreement had no organizer."""
    found = None
    for collection in ("agreements", "deliveries", "decisions"):
        for obj in record.get(collection) or []:
            actor = ((obj.get("actor") or {}).get("extensions") or {}).get("com.prooftask.actor")
            section = actor.get("organizer") if isinstance(actor, dict) else None
            if isinstance(section, dict) and section.get("schema") == "prooftask.organizer-statement/v1" and section.get("decisions") == "NONE" \
                    and section.get("statement") == "The organizer took part in no decision." and (found is None or obj["recordedAt"] >= found[0]):
                found = (obj["recordedAt"], section)
    return None if found is None else {"organizer": found[1]["organizer"], "acts": found[1]["acts"], "pays": found[1]["pays"],
                                       "attestations": len(found[1]["attestations"]), "decisions": "NONE", "statement": found[1]["statement"]}


def inspect_record_sessions(package_bytes, trust, *, anchor_trust=None):
    """Verify the native Package from a delivery download and return its private session observations.

    The timeline contains account identifiers. Keep it with the private record. Each observation is
    asserted by the issuer. The account holder's signature and independent timestamps have separate
    evidence. An unverified artifact or inconsistent observation raises ValueError.
    """
    return _inspect_delivery(package_bytes, trust, anchor_trust, check_result_file=False)


def inspect_result_file(file_bytes, trust, *, anchor_trust=None, openings_bytes=None):
    """Verify the downloaded file's signed Package, session timeline, public registration and selected private fields offline.

    Issuer keys and optional timestamp roots come from the caller. Read uncheckedResultFileFields for
    supplementary evidence outside this inspection. A separate openings file takes precedence over embedded openings.
    Only counts are returned for private fields. Their verification is separate from the delivery decision.
    """
    return _inspect_delivery(file_bytes, trust, anchor_trust, check_result_file=True, openings_bytes=openings_bytes)


def _inspect_delivery(package_bytes, trust, anchor_trust, *, check_result_file, openings_bytes=None):
    if not isinstance(package_bytes, bytes):
        raise ValueError("Supply the original Package or result file bytes")
    try:
        package = parse_bytes(package_bytes, 17 * 1024 * 1024)
        result_file = isinstance(package, dict) and package.get("schema") == "prooftask.result-review/v1"
        if check_result_file and not result_file:
            raise ValueError("RESULT_FILE_REQUIRED")
        wrapper = package if result_file and check_result_file else None
        if openings_bytes is not None:
            if not isinstance(openings_bytes, bytes):
                raise ValueError("Supply the original private openings file bytes")
            wrapper = {**package, "privateContentOpenings": parse_bytes(openings_bytes, 8 * 1024 * 1024)}
        if result_file:
            attachments = ("status", "registration", "privateContentOpenings")
            if set(package) - {"schema", "record", "trust", *attachments}:
                raise ValueError("UNKNOWN_RESULT_FILE_FIELD")
            checked = {"registration", "privateContentOpenings"} if check_result_file else set()
            if openings_bytes is not None:
                checked.discard("privateContentOpenings")
            unchecked = [field for field in attachments if field in package and field not in checked]
            # Trust is supplied separately by the holder. Only the signed inner record supplies account observations.
            package = package.get("record")
        if not isinstance(package, dict) or package.get("schema") != PACKAGE:
            raise ValueError("FULL_NATIVE_PACKAGE_REQUIRED")
        from ._sessions import PRIVATE_CONTENT
        details = verify_package(package, trust, {PRIVATE_CONTENT}, anchor_trust, inspect_sessions=True, result_file=wrapper)
        if result_file:
            details["uncheckedResultFileFields"] = unchecked
            if check_result_file and "privateContentOpenings" in wrapper:
                details["privateContentSource"] = "SUPPLIED_FILE" if openings_bytes is not None else "INCLUDED_IN_RECORD"
        return details
    except (Fail, InputError) as error:
        raise ValueError(error.code) from error
    except (KeyError, TypeError, AttributeError, IndexError) as error:
        raise ValueError("SESSION_SOURCE_BINDING_INVALID") from error


def jurisdiction_profile(reference, entry=None):
    if entry is None:
        return {**reference, "status": "REFERENCE_ONLY"}
    reason = "JURISDICTION_PROFILE_MISMATCH"
    demand(entry.get("mediaType") == "application/json" and isinstance(entry.get("data"), str)
           and len(entry["data"]) <= (65536 * 4 + 2) // 3, reason)
    try:
        data = _file_bytes(entry)
        document = parse_bytes(data, max_bytes=65536)
    except (Fail, InputError) as error:
        raise Fail(reason) from error
    demand("sha256:" + sha256_hex(data) == entry.get("sha256"), reason)
    demand(isinstance(document, dict) and document.get("id") == reference["id"]
           and document.get("version") == reference["version"] and json_digest(document) == reference["digest"], reason)
    # S25: a document in the neutral profile format must have its shape; no publisher's naming rule is applied.
    if document.get("schema") == NEUTRAL_PROFILE_SCHEMA:
        try:
            check_schema(document, _data("jurisdiction-profile-1.schema.json"))
        except (Fail, InputError) as error:
            raise Fail(reason) from error
    return {**reference, "status": "VERIFIED"}


NEUTRAL_PROFILE_SCHEMA = "https://humanjudgment.org/ns/jurisdiction-profile/1"


def cited_rules_report(rules, legal, documents):
    """S23 (TypeScript: citedRulesReport): each cited rule, checked against its profile document when supplied."""
    out = []
    for rule in rules:
        document = documents((rule.get("profile") or legal)["digest"])
        if document is not None:
            node = document
            for part in [p.replace("~1", "/").replace("~0", "~") for p in rule["pointer"].split("/")[1:]]:
                if isinstance(node, dict):
                    node = node.get(part)
                elif isinstance(node, list) and part.isdigit() and str(int(part)) == part and int(part) < len(node):
                    node = node[int(part)]
                else:
                    node = None
            review = node.get("review") if isinstance(node, dict) else None
            ok = isinstance(review, dict) and review.get("status") == rule["review"]
            if rule["review"] == "REVIEWED":
                ok = ok and review.get("date") == rule.get("reviewedAt") and review.get("ref") == rule.get("reviewRef")
            else:
                ok = ok and "reviewedAt" not in rule and "reviewRef" not in rule
            demand(ok, "JURISDICTION_PROFILE_MISMATCH")
        entry = {}
        if "profile" in rule:
            entry["profile"] = {k: rule["profile"][k] for k in ("id", "version", "digest")}
        entry.update({"pointer": rule["pointer"], "review": rule["review"]})
        for k in ("reviewedAt", "reviewRef"):
            if k in rule:
                entry[k] = rule[k]
        entry["status"] = "VERIFIED" if document is not None else "REFERENCE_ONLY"
        out.append(entry)
    return out


def verify_presentation(presentation, trust, handlers):
    keys = KeyPolicy(trust, weigh_revoked=True)
    record, disclosed, total, _closure, _pending = verify_record_jwt(presentation, keys, False, handlers)
    demand(not _leaks(record), "PARTIAL_PRESENTATION_LEAKS_COMMITTED_CONTENT")
    supplemented = record["schema"] in SUPPLEMENTED
    _party_signing.check_signing_members(record, language_tag, demand)
    demand(supplemented or not keys.revoked_uses, "ISSUER_KEY_NOT_VALID_AT_ISSUANCE")
    status, key_reasons = revoked_decision(keys.revoked_uses)
    limitations = check_limitations(record)
    reporters = check_reporters(record)
    report = {"schema": REPORTS[record["schema"]], "issuer": record["identity"]["issuer"],
              "status": "INDETERMINATE" if status == "INDETERMINATE" else "PARTIAL_DISCLOSURE", "closure": "NOT_ESTABLISHED",
              "disclosures": {"disclosed": disclosed, "total": total}}
    if keys.issuer_signatures is not None:
        report["issuerSignatures"] = keys.issuer_signatures
    if "limitations" in record:
        report["limitations"] = limitations
    if reporters:
        report["reporters"] = reporters
    report.update(delegations_member(record, set()))
    reference = record["specification"].get("legalContext", {}).get("jurisdictionProfile")
    if reference:
        report["jurisdictionProfile"] = jurisdiction_profile(reference)
        cited = record["specification"]["legalContext"].get("citedRules")
        if cited:
            report["jurisdictionProfile"]["citedRules"] = cited_rules_report(cited, reference, lambda d: None)
    report.update(_party_signing.party_signing_report(record))
    report.update(_party_signing.credentials_report(record))
    report.update(_party_signing.regions_report(record, lambda ref: None))
    report.update(record_statement_members(record, True))
    if _agent_signature.uses(record):
        report["agentSignatures"] = agent_signatures(record, partial=True)
    location, location_reasons = _references.data_location_report(record) if record["schema"] == RECORD_13 else ({}, [])
    report.update(location)
    report.update(operation_attributions(record, False))
    report["reasons"] = _unique(["PARTIAL_DISCLOSURE", "JEP_ORIGIN_EVIDENCE_NOT_INCLUDED", "ACTOR_ATTRIBUTION_RECORDER_ASSERTION"] + limitations + location_reasons + key_reasons)
    report["commitments"] = record["commitments"]
    return report


# ---------- Status ----------
STATES = ("OPEN", "AGREED", "SUBMITTED", "CHANGES_REQUESTED", "AWAITING_EVIDENCE", "CONFORM", "NONCONFORM", "INDETERMINATE",
          "CONTESTED", "WITHDRAWN", "SUPERSEDED")


def verify_status(status, trust, expected, checked_at, handlers):
    check_schema(status, SCHEMAS[STATUS])
    issuer_did(status["identity"]["issuer"])
    demand(_URI.match(status["identity"]["resultId"]) is not None and status["state"] in STATES, "STATUS_SHAPE_INVALID")
    require_time(status["observedAt"])
    require_time(status["expiresAt"])
    lifetime = epoch_ms(status["expiresAt"]) - epoch_ms(status["observedAt"])
    demand(0 < lifetime <= 300000, "STATUS_VALIDITY_INVALID")
    check_extensions(status, handlers)
    require_time(checked_at)
    header, payload = verify_compact_jwt(status["signature"], KeyPolicy(trust))
    observation = {k: v for k, v in status.items() if k != "signature"}
    observation.update({"iss": status["identity"]["issuer"], "iat": epoch_ms(status["observedAt"]) / 1000})
    demand(header.get("typ") == "conformity-status+jwt" and same(payload, observation), "STATUS_SIGNATURE_BINDING_MISMATCH")
    demand(status["identity"]["issuer"] == expected.get("issuer"), "ISSUER_IDENTIFIER_MISMATCH")
    demand(status["identity"]["resultId"] == expected.get("resultId") and status["headDigest"] == expected.get("headDigest"), "STATUS_RECORD_BINDING_MISMATCH")
    fresh = status["observedAt"] <= checked_at < status["expiresAt"]
    reasons = ["ACTOR_ATTRIBUTION_RECORDER_ASSERTION"] + ([] if fresh else ["STATUS_NOT_YET_VALID" if checked_at < status["observedAt"] else "STATUS_EXPIRED"])
    return {"schema": REPORT_10, "issuer": status["identity"]["issuer"], "status": "VERIFIED_WITH_LIMITATIONS", "closure": "NOT_ESTABLISHED",
            "disclosures": {"disclosed": 0, "total": 0}, "reasons": reasons, "currentStatus": "FRESH" if fresh else "UNKNOWN",
            "currentState": status["state"] if fresh else None}


# ---------- Summary (VC 2.0, Data Integrity eddsa-jcs-2022) ----------
SUMMARY_CONTEXTS = ["https://www.w3.org/ns/credentials/v2", SUMMARY + "/context.jsonld"]
SUMMARY_BOUNDARY = {"confirmation": "BUYER_CONFIRMATION", "independentVerification": "NOT_PERFORMED", "originalResult": "NOT_INCLUDED",
                    "companyAuthority": "NOT_INDEPENDENTLY_VERIFIED", "externalSignature": "NOT_CHECKED", "payment": "NOT_CHECKED"}


def _subject_extensions(value, handlers):
    if isinstance(value, dict):
        if "extensions" in value or "critical" in value:
            check_extensions(value, handlers)
        for key, child in value.items():
            if key not in ("extensions", "critical"):
                _subject_extensions(child, handlers)
    elif isinstance(value, list):
        for child in value:
            _subject_extensions(child, handlers)


def verify_summary(summary, trust, handlers):
    origin = issuer_origin_of_did(summary.get("issuer"))
    check_schema(summary, SCHEMAS[SUMMARY])
    status_id = summary["credentialStatus"].get("id") if isinstance(summary.get("credentialStatus"), dict) else None
    demand(summary["schema"] == SUMMARY and same(summary["@context"], SUMMARY_CONTEXTS) and same(summary["type"], ["VerifiableCredential", "ConformitySummary"])
           and summary["credentialStatus"].get("type") == "ConformityStatus" and isinstance(status_id, str) and status_id.startswith("https://"), "SUMMARY_SHAPE_INVALID")
    subject = summary["credentialSubject"]
    demand(subject.get("id") and subject.get("title") and isinstance(subject.get("criteria"), list) and subject.get("introductionBasis") == "PARTY_DESCRIPTION"
           and subject.get("coverage") == "PUBLIC_SELECTED_RESULTS_NOT_COMPLETE_HISTORY" and same(subject.get("verification"), SUMMARY_BOUNDARY), "SUMMARY_BOUNDARY_INVALID")
    demand(_URI.match(subject["id"]) is not None, "INVALID_SUBJECT_ID")
    require_time(summary["validFrom"])
    _subject_extensions(subject, handlers)
    proof = summary["proof"]
    demand(proof.get("created") == summary["validFrom"], "SUMMARY_TIME_MISMATCH")
    demand(isinstance(proof, dict) and set(proof) == {"@context", "type", "cryptosuite", "created", "verificationMethod", "proofPurpose", "proofValue"}
           and proof["type"] == "DataIntegrityProof" and proof["cryptosuite"] == "eddsa-jcs-2022" and proof["proofPurpose"] == "assertionMethod"
           and same(proof["@context"], summary["@context"]) and isinstance(proof["proofValue"], str) and proof["proofValue"].startswith("z"), "INVALID_PROOF")
    did = issuer_did(origin)
    demand(isinstance(proof["verificationMethod"], str) and proof["verificationMethod"].startswith(did + "#"), "ISSUER_IDENTIFIER_MISMATCH")
    signature = base58_decode(proof["proofValue"][1:])
    demand(len(signature) == 64, "INVALID_SIGNATURE")
    options = {k: v for k, v in proof.items() if k != "proofValue"}
    document = {k: v for k, v in summary.items() if k != "proof"}
    public_key = KeyPolicy(trust).key(origin, proof["verificationMethod"][len(did) + 1:], proof["created"])
    signed = hashlib.sha256(canonical_bytes(options)).digest() + hashlib.sha256(canonical_bytes(document)).digest()
    demand(_ed25519.verify(public_key, signed, signature), "INVALID_SIGNATURE")
    return {"schema": REPORT_10, "issuer": origin, "status": "VERIFIED_WITH_LIMITATIONS", "closure": "NOT_ESTABLISHED",
            "disclosures": {"disclosed": 0, "total": 0}, "reasons": ["ACTOR_ATTRIBUTION_RECORDER_ASSERTION", "PUBLIC_SUMMARY_NOT_FULL_RECORD"],
            "currentStatus": "NOT_CHECKED"}


# ---------- entry point ----------
def _unique(items):
    out = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def invalid_report(code):
    return {"schema": REPORT_10, "status": "INVALID", "closure": "NOT_ESTABLISHED", "disclosures": {"disclosed": 0, "total": 0},
            "reasons": [code if code in REASONS else "INVALID_CONFORMITY_INPUT"]}


def verify_artifact(artifact, trust, checked_at=None, expected_status=None, handlers=None, anchor_trust=None, status_log=None, status_list=None,
                    referenced=None):
    """Verify a Conformity artifact offline and return the verification report (a dict).

    `artifact`: bytes as received (a Package, Status or Summary JSON document, or a compact SD-JWT presentation),
    or an already-parsed JSON value or SD-JWT string. `trust`: the relying party's issuer keys,
    `{"issuers": {"https://issuer.example": [{"id", "publicKeyPem", "status", "validFrom"?, "validUntil"?}]}}`.
    `checked_at` and `expected_status` (`issuer`, `resultId`, `headDigest`) are required for a Status.
    `handlers` names the critical extensions the caller supports (none by default).
    `anchor_trust` optionally replaces the bundled TSA roots and Bitcoin checkpoints with caller-held trust.
    `status_log` (the issuer's status log, or a list of mirror copies) or `status_list` (a Token Status List JWT) adds the
    record's standing after issuance (`standing`). A superseded record keeps its verdict.
    Supply `checked_at` for freshness checks. A partitioned record requires a matching signed checkpoint and clock.
    `referenced` (a list of referenced records: Packages or presentations) reports each typed reference of the record
    (`references`): verified, not supplied or mismatched. A reference never changes the verdict.
    """
    handlers = handlers or {}
    try:
        # S15: a key-history log carried with the trust policy extends the pinned keys through signed rotations.
        trust, history = _issuer_history.apply(trust, _fail, canonical_time, b64url_decode)
    except (Fail, InputError) as error:
        return _error_report(error.code)
    report = _verify_artifact(artifact, trust, checked_at, expected_status, handlers, anchor_trust)
    # Report 1.3 `issuerHistory`: never on an INVALID report or one under an earlier report version.
    if history is not None and report.get("status") != "INVALID" and report.get("schema") == REPORT_13:
        report = dict(report, issuerHistory=history)
    # S41 Report 1.3 `references`: every reference of a record that is not INVALID; supplied records are matched by digest or id.
    references = _artifact_references(artifact) if report.get("status") != "INVALID" and report.get("schema") == REPORT_13 else None
    if references:
        supplied = []
        for item in referenced or []:
            verdict = _verify_artifact(item, trust, checked_at, expected_status, handlers, anchor_trust).get("status")
            presentation = _presentation_of(item)
            facts = None if presentation is None else _references.supplied_record(presentation, verdict, parse_presentation, b64url_decode,
                                                                                    parse_bytes, resolve_disclosures)
            if facts is not None:
                supplied.append(facts)
        entries, added = _references.reference_report(references, supplied)
        report = dict(report, references=entries, reasons=report["reasons"] + [r for r in added if r not in report["reasons"]])
    # S45/S19 Report 1.3 `standing`: only when a status log or list was supplied; the signature verdict never changes.
    sources = {k: v for k, v in (("statusLog", status_log), ("statusList", status_list)) if v is not None}
    if sources and report.get("status") != "INVALID" and report.get("schema") == REPORT_13:
        facts = _standing_facts(artifact)
        if facts is not None:
            digest, payload, scoped = facts
            # Unknown modules or unsupported signatures may have bypassed shape and semantic validation.
            if report.get("status") == "INDETERMINATE" and (scoped or "standingProof" in payload):
                return report
            keys = KeyPolicy(trust)
            member, reasons, undetermined = _standing.standing(digest, payload, sources, lambda token: verify_compact_jwt(token, keys),
                                                             canonical_time, epoch_ms, b64url_decode, time_of_ms, checked_at, scoped)
            report = dict(report, standing=member, reasons=report["reasons"] + [r for r in reasons if r not in report["reasons"]])
            if undetermined:
                report["status"] = "INDETERMINATE"
    return report


def _presentation_of(artifact):
    """The record presentation inside a Package, a JSON-serialized presentation or a compact presentation, or None."""
    try:
        if isinstance(artifact, (bytes, bytearray)):
            artifact = decode_utf8(bytes(artifact))
        if isinstance(artifact, str) and artifact.lstrip().startswith("{"):
            artifact = parse_text(artifact, 17 * 1024 * 1024)
        if isinstance(artifact, dict) and isinstance(artifact.get("files"), list):
            file = next((f for f in artifact["files"] if isinstance(f, dict) and f.get("path") in RECORD_FILES), None)
            return decode_utf8(b64url_decode(file["data"])) if file is not None and isinstance(file.get("data"), str) else None
        if isinstance(artifact, dict) and "payload" in artifact and "signatures" in artifact:
            return json.dumps(artifact)
        if isinstance(artifact, str):
            return artifact.strip()
        return None
    except (Fail, InputError, KeyError, TypeError, ValueError):
        return None


def _artifact_references(artifact):
    """The always-visible references of the record inside an artifact (read after it was verified), or None."""
    try:
        presentation = _presentation_of(artifact)
        if presentation is None:
            return None
        jwt, _, _ = parse_presentation(presentation)
        payload = parse_bytes(b64url_decode(jwt.split(".")[1]))
        references = payload.get("specification", {}).get("references")
        return references if isinstance(references, list) and references else None
    except (Fail, InputError, KeyError, TypeError, ValueError, AttributeError, IndexError):
        return None


def _standing_facts(artifact):
    """Digest, payload and key role of the verified record in a Package or presentation, or None."""
    try:
        if isinstance(artifact, (bytes, bytearray)):
            artifact = decode_utf8(bytes(artifact))
        if isinstance(artifact, str) and artifact.lstrip().startswith("{"):
            artifact = parse_text(artifact, 17 * 1024 * 1024)
        if isinstance(artifact, dict) and artifact.get("schema") == PACKAGE:
            file = next(f for f in artifact["files"] if isinstance(f, dict) and f.get("path") in RECORD_FILES)
            presentation = decode_utf8(b64url_decode(file["data"]))
        elif isinstance(artifact, dict) and "payload" in artifact and "signatures" in artifact:
            presentation = json.dumps(artifact)
        elif isinstance(artifact, str):
            presentation = artifact.strip()
        else:
            return None
        return _standing.record_facts(presentation, parse_presentation, b64url_decode, parse_bytes)
    except (Fail, InputError, StopIteration, KeyError, TypeError, ValueError, IndexError):
        return None


def _fail(code):
    raise Fail(code)


def _error_report(code):
    if code in (_modules.NEWER_THAN_VERIFIER, "ACCEPTANCE_TERMS_NOT_SUPPORTED", "SIGNATURE_ALGORITHM_UNSUPPORTED"):
        # A neutral feature of a later revision: the artifact may be valid under a newer verifier.
        return {"schema": REPORT_13, "status": "INDETERMINATE", "closure": "NOT_ESTABLISHED",
                "disclosures": {"disclosed": 0, "total": 0}, "reasons": [code]}
    return invalid_report(code)


def _verify_artifact(artifact, trust, checked_at, expected_status, handlers, anchor_trust):
    try:
        if isinstance(artifact, (bytes, bytearray)):
            text = decode_utf8(bytes(artifact))
            artifact = parse_text(text, 17 * 1024 * 1024) if text.lstrip().startswith("{") else text.strip()
        elif isinstance(artifact, str) and artifact.lstrip().startswith("{"):
            artifact = parse_text(artifact, 17 * 1024 * 1024)
        if isinstance(artifact, str):
            return verify_presentation(artifact.strip(), trust, handlers)
        if not isinstance(artifact, dict):
            raise Fail("UNSUPPORTED_CONFORMITY_ARTIFACT")
        schema = artifact.get("schema")
        if schema == PACKAGE:
            return verify_package(artifact, trust, handlers, anchor_trust)
        if schema == SUMMARY:
            return verify_summary(artifact, trust, handlers)
        if schema == STATUS:
            demand(isinstance(expected_status, dict) and checked_at is not None, "STATUS_BINDING_AND_CLOCK_REQUIRED")
            return verify_status(artifact, trust, expected_status, checked_at, handlers)
        if "payload" in artifact and "signatures" in artifact:
            # S11: a presentation in the SD-JWT JSON serialization.
            return verify_presentation(json.dumps(artifact), trust, handlers)
        if "presentation" in artifact or "sdJwt" in artifact:
            # A presentation is only the compact SD-JWT; an object carrying it is not a format of its own.
            demand(not (_leaks(artifact) or any(k in artifact for k in ("tsto", "jepEvents", "files"))), "PARTIAL_PRESENTATION_LEAKS_COMMITTED_CONTENT")
            raise Fail("INVALID_PARTIAL_PRESENTATION")
        raise Fail("UNSUPPORTED_CONFORMITY_ARTIFACT")
    except (Fail, InputError) as error:
        return _error_report(error.code)
    except (KeyError, TypeError, AttributeError, IndexError, ValueError):
        # A member the checks above needed was missing or of the wrong type after the schema step.
        return invalid_report("INVALID_CONFORMITY_INPUT")


verify_record = verify_artifact
