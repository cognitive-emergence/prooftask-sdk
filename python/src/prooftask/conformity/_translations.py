"""Issuer-profile reading of a ProofTask record (G1 and G3, 2026-12-14), the same steps as the Node verifier.

The issuer's signed snapshot extension ``com.prooftask.snapshot`` may state the buyer's reference number (not a basis for
payment) and commit each party-provided translation of the agreement text by SHA-256. A Package may carry each translation's
bytes at ``translations/<hex>.txt``. A translation never changes the verdict on the original."""
import base64
import hashlib
import re

TRANSLATION_PREFIX = "translations/"
TRANSLATION_MEDIA_TYPE = "text/plain; charset=utf-8"
_DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")


def translation_path(digest):
    return TRANSLATION_PREFIX + digest[len("sha256:"):] + ".txt"


def _snapshot(record):
    from .verifier import RECORD_13  # the one schema constant; imported here, the verifier imports this module
    if not isinstance(record, dict) or record.get("schema") != RECORD_13:
        return None
    value = (record.get("extensions") or {}).get("com.prooftask.snapshot") if isinstance(record.get("extensions"), dict) else None
    return value if isinstance(value, dict) else None


def record_buyer_reference(record):
    ref = (_snapshot(record) or {}).get("buyerReference")
    value = ref.get("value") if isinstance(ref, dict) else None
    return value if isinstance(value, str) and 0 < len(value) <= 128 else None


def committed_translations(record):
    items = (_snapshot(record) or {}).get("agreementTranslations")
    out = []
    for t in items if isinstance(items, list) else []:
        if (isinstance(t, dict) and isinstance(t.get("language"), str) and len(t["language"]) <= 35 and t.get("providedBy") in ("BUYER", "SUPPLIER")
                and isinstance(t.get("sha256"), str) and _DIGEST.match(t["sha256"])):
            out.append({"language": t["language"], "providedBy": t["providedBy"], "sha256": t["sha256"]})
    return out


def translation_file_matches(entry, digest):
    if (not isinstance(entry, dict) or entry.get("mediaType") != TRANSLATION_MEDIA_TYPE or entry.get("sha256") != digest
            or entry.get("encoding") != "base64url" or not isinstance(entry.get("data"), str)):
        return False
    data = entry["data"]
    if not re.fullmatch(r"[A-Za-z0-9_-]*", data) or len(data) % 4 == 1:
        return False
    try:
        raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)) if data else b""
    except ValueError:
        return False
    return "sha256:" + hashlib.sha256(raw).hexdigest() == digest


def translation_checks(record, files=None):
    by_path = {f.get("path"): f for f in (files if isinstance(files, list) else []) if isinstance(f, dict) and isinstance(f.get("path"), str)}
    out = []
    for c in committed_translations(record):
        entry = by_path.get(translation_path(c["sha256"]))
        status = "MISSING" if entry is None else "MATCH" if translation_file_matches(entry, c["sha256"]) else "MISMATCH"
        out.append(dict(c, status=status))
    return out
