"""Verify optional Conformity Package evidence, independently from the signed Record and JEP checks."""
import base64
import hashlib
import re
import subprocess

from ._anchor_policy import DEFAULT_TRUST
from ._bitcoin import verify_bitcoin
from ._json import canonical_bytes, is_integer, parse_bytes
from ._timestamp import prepare_validation, pem_blocks, timestamp


INDEX = "evidence/anchors.json"
TYPED = "https://humanjudgment.org/ns/conformity-anchors/1.3"
LEGACY = "https://humanjudgment.org/ns/conformity-anchors/1.0"
UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
PROOF_ERRORS = (KeyError, TypeError, ValueError, IndexError, OverflowError, OSError, subprocess.SubprocessError)


def need(ok):
    if not ok:
        raise ValueError("invalid anchor evidence")


def exact(value, required, optional=()):
    need(isinstance(value, dict) and set(required) <= value.keys() <= set(required) | set(optional))


def path(value, directory):
    need(isinstance(value, str) and value.startswith("evidence/" + directory + "/") and len(value) < 200
         and not any(p in ("", ".", "..") for p in value.split("/")) and ".." not in value
         and re.fullmatch(r"[a-z0-9/._-]+", value))


IMPRINT_ALGS = ("sha-256", "sha-384", "sha-512")


def _subject(s):
    """TypeScript: isAnchorSubject."""
    if not isinstance(s, dict):
        return False
    if s.get("kind") in ("RECORD", "PARTY_SIGNATURE"):
        return len(s) == 2 and isinstance(s.get("digest"), str) and HEX.fullmatch(s["digest"]) is not None
    return (s.get("kind") == "EVENT_HEAD" and len(s) == 3 and isinstance(s.get("eventId"), str) and UUID.fullmatch(s["eventId"]) is not None
            and isinstance(s.get("eventHash"), str) and re.fullmatch(r"sha256:[a-f0-9]{64}", s["eventHash"]) is not None)


def validate_index(raw):
    index = parse_bytes(raw, 1024 * 1024)
    typed = index["schema"] == TYPED
    need(typed or (index["schema"] == LEGACY and len(raw) <= 65536))
    exact(index, ("schema", "subject", "items"), () if typed else ("omitted",))
    exact(index["subject"], ("alg", "digest"))
    need(index["subject"]["alg"] == "sha-256" and HEX.fullmatch(index["subject"]["digest"]))
    need(isinstance(index["items"], list) and len(index["items"]) <= (1024 if typed else 32))
    if "omitted" in index:
        need(is_integer(index["omitted"], 1, 10000))
    referenced = {INDEX}
    used_tokens = set()
    for item in index["items"]:
        if typed and item.get("type") == "rfc4998-ers":
            # S10: an RFC 4998 evidence record is reserved: listed as unsupported, never failed.
            exact(item, ("type", "path", "subjects"))
            need(isinstance(item["subjects"], list) and 1 <= len(item["subjects"]) <= 16 and all(_subject(s) for s in item["subjects"]))
            path(item["path"], "ers")
            referenced.add(item["path"])
            continue
        time = item["type"] == "rfc3161"
        need(time or item["type"] == "opentimestamps")
        if typed:
            sub = item["subject"]
            if sub["kind"] == "EVENT_HEAD":
                exact(sub, ("kind", "eventId", "eventHash"))
                need(time and UUID.fullmatch(sub["eventId"]) and re.fullmatch(r"sha256:[a-f0-9]{64}", sub["eventHash"]))
            else:
                exact(sub, ("kind", "digest"))
                need(sub["kind"] in ("RECORD", "PARTY_SIGNATURE") and HEX.fullmatch(sub["digest"]))
                if sub["kind"] == "RECORD":
                    need(sub["digest"] == index["subject"]["digest"])
                else:
                    need(time)
        if time:
            exact(item, ("type", "token", "subject", "assurance") if typed else ("type", "token"),
                  ("alg", "renewals", "validation") if typed else ("renewals", "validation", "target"))
            need(item.get("alg", "sha-256") in IMPRINT_ALGS)
            if typed:
                need(item["assurance"] in ("BEST_EFFORT", "CONTRACTED"))
            if "target" in item:
                target = item["target"]
                exact(target, ("alg", "digest", "kind"))
                need(target["kind"] == "party-signature" and target["alg"] == "sha-256" and HEX.fullmatch(target["digest"]))
            if "renewals" in item:
                need(isinstance(item["renewals"], list) and 1 <= len(item["renewals"]) <= 32)
                for renewal in item["renewals"]:
                    exact(renewal, ("token",), ("alg", "validation") if typed else ("validation",))
                    need(renewal.get("alg", "sha-256") in IMPRINT_ALGS)
            for ref in [item] + item.get("renewals", []):
                path(ref["token"], "rfc3161")
                if typed:
                    need(ref["token"] not in used_tokens)
                    used_tokens.add(ref["token"])
                referenced.add(ref["token"])
                if "validation" in ref:
                    path(ref["validation"], "ltv")
                    referenced.add(ref["validation"])
        else:
            exact(item, ("type", "subject", "proof") if typed else ("type", "proof"), ("headers",))
            path(item["proof"], "ots")
            referenced.add(item["proof"])
            if "headers" in item:
                headers = item["headers"]
                exact(headers, ("path", "fromHeight"))
                need(is_integer(headers["fromHeight"], 0))
                path(headers["path"], "bitcoin")
                referenced.add(headers["path"])
    return index, referenced


def obj(value):
    return value if isinstance(value, dict) else {}


def event_heads(events, history):
    """Eligible event heads from the signed history (conformity-module-anchoring-1.md): each DELIVERY and DECISION row and
    the AGREEMENT row that completes the agreement (the second), in history order. JEP extensions are not read."""
    committed = {}
    for event in events:
        committed["sha256:" + hashlib.sha256(canonical_bytes(event)).hexdigest()] = event
    result = []
    agreements = 0
    for row in history if isinstance(history, list) else []:
        row = obj(row)
        kind = row.get("kind")
        if kind == "AGREEMENT":
            agreements += 1
        if not (kind in ("DELIVERY", "DECISION") or (kind == "AGREEMENT" and agreements == 2)):
            continue
        row_id, digest, time = row.get("id"), row.get("eventDigest"), row.get("recordedAt")
        if not (isinstance(row_id, str) and row_id.startswith("urn:uuid:") and UUID.fullmatch(row_id[9:])
                and isinstance(digest, str) and isinstance(time, str)):
            continue
        result.append({"eventId": row_id[9:], "eventHash": digest, "eventKind": kind, "recorderTime": time,
                       "hashMatches": obj(committed.get(digest)).get("id") == row_id})
    return result


def anchoring_policy(record):
    """The agreed native anchoring policy, or None. The neutral reading never consults an issuer extension."""
    policy = record["specification"].get("anchoringPolicy")
    return policy if isinstance(policy, dict) else None


def selected_time(record):
    policy = anchoring_policy(record)
    return policy is not None and policy["eventTime"]["requirement"] != "OFF"


def bitcoin_allowed(record):
    policy = anchoring_policy(record)
    return policy is None or policy["publicChain"]["requirement"] != "OFF"


def restricted_tsa(trust, record):
    roots, oids = trust["timeStampRoots"], trust.get("timeStampPolicyOids")
    if selected_time(record):
        frozen = record["specification"]["anchoringPolicy"]["eventTime"]
        pins = [root[len("sha256:"):] for root in frozen.get("tsaRoots", [])]
        if pins:
            selected = []
            for root in roots:
                for der in pem_blocks(root["pem"].encode("ascii"), b"CERTIFICATE"):
                    fingerprint = hashlib.sha256(der).hexdigest()
                    if fingerprint in pins:
                        pem = "-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der).decode("ascii") + "-----END CERTIFICATE-----\n"
                        selected.append(dict(root, pem=pem, sha256=fingerprint))
            roots = selected
        if frozen.get("policyOids"):
            oids = [o for o in frozen["policyOids"] if not oids or o in oids] or ["0"]
    return roots, oids


def select_time(entries):
    return min(entries, key=lambda t: (t["revocation"] != "CHECKED", t["latestTime"]))


def verify_anchors(presentation, record, events, read, trust=None):
    digest = hashlib.sha256(presentation.split("~", 1)[0].encode("ascii")).hexdigest()
    absent = {"status": "NOT_PRESENT"}
    failed = {"status": "FAILED"}
    report = {"subject": {"alg": "sha-256", "digest": digest}, "time": absent, "bitcoin": absent, "earliestIndependentTime": None}
    try:
        raw = read(INDEX, 1024 * 1024)
    except FileNotFoundError:
        raw = None
    except ValueError:
        return dict(report, time=failed, bitcoin=failed), ["ANCHOR_EVIDENCE_INVALID"], {INDEX}, False
    required = selected_time(record)
    if raw is None:
        reasons = ["ANCHOR_EVIDENCE_NOT_PRESENT"]
        heads = event_heads(events, record.get("history")) if required else []
        if heads:
            report["eventHeads"] = [dict(h, time=absent) for h in heads]
            reasons.append("EVENT_HEAD_TIME_ANCHOR_NOT_PRESENT")
        return report, reasons, set(), required
    try:
        index, paths = validate_index(raw)
    except PROOF_ERRORS:
        return dict(report, time=failed, bitcoin=failed), ["ANCHOR_EVIDENCE_INVALID"], {INDEX}, False
    typed = index["schema"] == TYPED
    items = index["items"]
    if index["subject"]["digest"] != digest:
        if any(i["type"] == "rfc3161" for i in items):
            report["time"] = failed
        if any(i["type"] == "opentimestamps" for i in items):
            report["bitcoin"] = failed
        return report, ["ANCHOR_SUBJECT_MISMATCH"], paths, typed
    trust = DEFAULT_TRUST if trust is None else trust
    roots, oids = restricted_tsa(trust, record)
    times, blocks, unbound, independent, record_times = [], [], [], [], []
    signatures, matches = {}, {}
    heads = event_heads(events, record.get("history")) if typed or required else []
    by_id = {h["eventId"]: h for h in heads}
    reasons = ["ANCHOR_EVIDENCE_OMITTED"] if "omitted" in index else []
    failures = set()
    # Most entries refer to the same LTV snapshot. Reuse its parsed certificates and CRLs within this call.
    # Keep only the most recent snapshot, independently of the number of index entries.
    material_path, material = object(), None

    unsupported, unsupported_alg = [], False

    def token(entry, imprint):
        data = read(entry["token"], 65536)
        nonlocal material_path, material
        path = entry.get("validation")
        if path != material_path:
            pem = read(path, 1024 * 1024) if path else b""
            material = prepare_validation(roots, pem)
            material_path = path
        try:
            return data, timestamp(data, imprint, roots, policies=oids, material=material, imprint_alg="sha-512" if entry.get("alg") == "sha-512" else "sha-256")
        except ValueError as error:
            if str(error) == "TRUST_TIME_POLICY_MISMATCH":
                failures.add(str(error))
            raise

    def check_time(item, imprint):
        previous, result = token(item, imprint)
        if "renewals" in item and any(r.get("alg") == "sha-384" for r in item["renewals"]):
            nonlocal unsupported_alg
            unsupported_alg = True
            result["renewals"] = {"status": "UNSUPPORTED", "count": len(item["renewals"])}
        elif "renewals" in item:
            latest = result["genTime"]
            renewal = {"status": "VERIFIED", "count": len(item["renewals"])}
            try:
                for ref in item["renewals"]:
                    previous, nxt = token(ref, (hashlib.sha512 if ref.get("alg") == "sha-512" else hashlib.sha256)(previous).hexdigest())
                    need(nxt["genTime"] >= latest)
                    latest = nxt["genTime"]
                renewal["latestGenTime"] = latest
            except PROOF_ERRORS:
                renewal["status"] = "FAILED"
                failures.add("TIME_ANCHOR_RENEWAL_NOT_VERIFIED")
            result["renewals"] = renewal
        return result

    for item in items:
        if item["type"] == "rfc4998-ers":
            unsupported.append({"type": item["type"], "path": item["path"]})
            continue
        sub = item.get("subject", {})
        if item["type"] == "rfc3161" and (item.get("alg") == "sha-384" or (item.get("alg") == "sha-512" and (sub.get("kind") != "RECORD" or "target" in item))):
            # S10 (TypeScript: verifyAnchorEvidence): an imprint algorithm this verifier does not implement for the subject.
            unsupported_alg = True
            if sub.get("kind") == "EVENT_HEAD":
                head = by_id.get(sub["eventId"])
                same = bool(head and head["eventHash"] == sub["eventHash"])
                entry = {"eventId": sub["eventId"], "eventHash": sub["eventHash"], "hashMatches": bool(same and head["hashMatches"])}
                if head:
                    entry.update(eventKind=head["eventKind"], recorderTime=head["recorderTime"])
                entry.update(assurance=item["assurance"], time={"status": "UNSUPPORTED"})
                (matches.setdefault(sub["eventId"], []) if same else unbound).append(entry)
            elif sub.get("kind") != "PARTY_SIGNATURE" and "target" not in item:
                record_times.append({"status": "UNSUPPORTED"})
            continue
        if sub.get("kind") == "EVENT_HEAD":
            event_id, event_hash = sub["eventId"], sub["eventHash"]
            head = by_id.get(event_id)
            same = bool(head and head["eventHash"] == event_hash)
            bound = bool(same and head["hashMatches"])
            entry = {"eventId": event_id, "eventHash": event_hash, "hashMatches": bound, "assurance": item["assurance"], "time": failed}
            if head:
                entry.update(eventKind=head["eventKind"], recorderTime=head["recorderTime"])
            if bound:
                try:
                    entry["time"] = check_time(item, event_hash[7:])
                except PROOF_ERRORS:
                    pass
            if entry["time"]["status"] == "FAILED":
                reasons.append("EVENT_HEAD_TIME_ANCHOR_NOT_VERIFIED")
            elif entry["time"]["revocation"] == "CHECKED":
                entry["existedNoLaterThan"] = entry["time"]["latestTime"]
            else:
                reasons.append("TIME_ANCHOR_REVOCATION_NOT_CHECKED")
            (matches.setdefault(event_id, []) if same else unbound).append(entry)
        elif item["type"] == "rfc3161":
            party = sub.get("digest") if sub.get("kind") == "PARTY_SIGNATURE" else item.get("target", {}).get("digest")
            entries = signatures.setdefault(party, []) if party else times
            try:
                record_imprint = hashlib.sha512(presentation.split("~", 1)[0].encode("ascii")).hexdigest() if item.get("alg") == "sha-512" else digest
                result = check_time(item, party or record_imprint)
                if typed:
                    result["assurance"] = item["assurance"]
                entries.append(result)
                if not party:
                    entry = result.copy()
                    if not typed:
                        entry.pop("latestTime")
                    record_times.append(entry)
            except PROOF_ERRORS:
                failures.add("SIGNATURE_TIME_ANCHOR_NOT_VERIFIED" if party else "TIME_ANCHOR_NOT_VERIFIED")
                if not party:
                    record_times.append(failed.copy())
        else:
            try:
                need(bitcoin_allowed(record))
                proof = read(item["proof"], 1024 * 1024)
                headers = item.get("headers")
                header_bytes = read(headers["path"], 60000 * 80) if headers else None
                blocks.append(verify_bitcoin(proof, digest, trust["bitcoin"], header_bytes, int(headers["fromHeight"]) if headers else 0))
            except PROOF_ERRORS:
                failures.add("BITCOIN_ANCHOR_NOT_VERIFIED")
    if heads or unbound:
        entries = []
        for head in heads:
            if head["eventId"] in matches:
                entries.extend(matches[head["eventId"]])
            else:
                entries.append(dict(head, time=absent))
                reasons.append("EVENT_HEAD_TIME_ANCHOR_NOT_PRESENT")
        report["eventHeads"] = entries + unbound
    if record_times:
        report["recordTimes"] = record_times
    if unsupported:
        report["unsupported"] = unsupported
    if unsupported_alg:
        reasons.append("TIME_ANCHOR_ALGORITHM_UNSUPPORTED")
    if times:
        chosen = select_time(times).copy()
        if not typed:
            chosen.pop("latestTime")
        report["time"] = chosen
        if chosen["revocation"] != "CHECKED":
            reasons.append("TIME_ANCHOR_REVOCATION_NOT_CHECKED")
        independent.extend(t["latestTime"] for t in times if t["revocation"] == "CHECKED")
    elif "TIME_ANCHOR_NOT_VERIFIED" in failures:
        report["time"] = failed
    for reason in ("TIME_ANCHOR_NOT_VERIFIED", "TIME_ANCHOR_RENEWAL_NOT_VERIFIED", "SIGNATURE_TIME_ANCHOR_NOT_VERIFIED", "TRUST_TIME_POLICY_MISMATCH"):
        if reason in failures:
            reasons.append(reason)
    if signatures:
        report["signatures"] = []
        for digest, values in signatures.items():
            best = select_time(values).copy() if values else failed.copy()
            best.pop("policy", None)
            report["signatures"].append({"digest": digest, "time": best})
    verified = [b for b in blocks if b[0]["status"] == "VERIFIED"]
    if verified:
        report["bitcoin"] = min(verified, key=lambda b: b[0]["height"])[0]
        reasons.append("BITCOIN_POW_LINKED_NOT_FULL_NODE")
        independent.extend(b[2] for b in verified)
    elif blocks:
        report["bitcoin"] = next((b[0] for b in blocks if "height" in b[0]), blocks[0][0])
        reasons.append("BITCOIN_CHECKPOINT_NOT_HELD" if any(b[1] == "BITCOIN_CHECKPOINT_NOT_HELD" for b in blocks) else "BITCOIN_ANCHOR_PENDING")
    if "BITCOIN_ANCHOR_NOT_VERIFIED" in failures:
        if not blocks:
            report["bitcoin"] = failed
        reasons.append("BITCOIN_ANCHOR_NOT_VERIFIED")
    if report["time"] == absent and report["bitcoin"] == absent:
        reasons.append("ANCHOR_EVIDENCE_NOT_PRESENT")
    report["earliestIndependentTime"] = min(independent, default=None)
    return report, list(dict.fromkeys(reasons)), paths, typed or required
