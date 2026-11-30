"""Per-party signing requirements, party signatures and language versions.

The report member ``partySigning`` states recorded facts only: what each party agreed, what was recommended, and the level
recorded for each signing act, stage by stage.
"""

LEVELS = ("ACCOUNT_CONFIRMATION", "PARTY_HELD_KEY", "EXTERNAL_SIGNATURE", "QUALIFIED_SIGNATURE")
_BINDING = ("PARTIES_AGREED", "WORKSPACE_POLICY")


def _rank(level):
    return LEVELS.index(level) if level in LEVELS else -1


def _highest(levels):
    high = "ACCOUNT_CONFIRMATION"
    for level in levels:
        if _rank(level) > _rank(high):
            high = level
    return high


def check_signing_members(record, language_tag, _demand):
    """Semantic rules beyond the schema shape; ``_demand(ok, code)`` raises the verifier's failure."""
    spec = record["specification"]
    roles = {p["id"]: p["role"] for p in spec["parties"]}
    required = spec.get("signingRequirements")
    if required is not None:
        seen = set()
        for r in required:
            _demand(r["partyId"] in roles and roles[r["partyId"]] != "THIRD_PARTY" and r["partyId"] not in seen, "INVALID_PARTY_SIGNING_REQUIREMENT")
            seen.add(r["partyId"])
            for name, binding in (("agreed", True), ("recommended", False)):
                part = r.get(name)
                if part is None:
                    continue
                _demand(len(part["sources"]) > 0 and part["level"] == _highest([s["level"] for s in part["sources"]])
                        and all((s["kind"] in _BINDING) == binding for s in part["sources"]), "INVALID_PARTY_SIGNING_REQUIREMENT")
            method = r["methodLevel"]
            _demand((method is None or _rank(method) >= 0)
                    and ("agreed" not in r or _rank(method or "ACCOUNT_CONFIRMATION") >= _rank(r["agreed"]["level"])), "INVALID_PARTY_SIGNING_REQUIREMENT")

    def check(rows, stage):
        for row in rows:
            if "partySignatures" not in row:
                continue
            _demand(required is not None, "INVALID_PARTY_SIGNATURE")
            parties = set()
            for s in row["partySignatures"]:
                entry = next((r for r in required if r["partyId"] == s["partyId"]), None)
                _demand(s["stage"] == stage and entry is not None and entry["methodLevel"] is not None and s["partyId"] not in parties
                        and (stage == "AGREEMENT" or roles.get(s["partyId"]) == "SECOND_PARTY"), "INVALID_PARTY_SIGNATURE")
                parties.add(s["partyId"])
                credential = s.get("credential")
                if credential is not None:
                    c = credential["trustListCheck"]
                    snapshot = c.get("snapshot")
                    # A definite answer names its snapshot; an undetermined one says why; nothing is checked before its list was fetched.
                    _demand(("reason" in c if c["result"] == "UNDETERMINED" else snapshot is not None)
                            and (c["result"] != "QUALIFIED" or "reason" not in c)
                            and (snapshot is None or snapshot["fetchedAt"] <= c["checkedAt"]), "INVALID_PARTY_CREDENTIAL")
                    # Operator-pinned roots are not an official list: a check on that basis never states a definite result.
                    _demand(c.get("basis") != "OPERATOR_PINNED" or c["result"] == "UNDETERMINED", "INVALID_PARTY_CREDENTIAL_BASIS")
                    r = c.get("revocation")
                    if r is not None:
                        facts = ("method", "source", "responseDigest", "thisUpdate", "nextUpdate")
                        if r["status"] == "UNDETERMINED":
                            ok = "reason" in r and not any(k in r for k in facts + ("revokedAt",))
                        else:
                            ok = "reason" not in r and all(k in r for k in facts) and ("revokedAt" not in r or r["status"] == "REVOKED")
                        _demand(ok, "INVALID_PARTY_CREDENTIAL_REVOCATION")
                    issuer = credential.get("issuerCheck")
                    # A chain to a published issuer names the certificate it reached and no reason; any other result says why.
                    if issuer is not None:
                        chained = issuer["result"] == "CHAINS_TO_PUBLISHED_ISSUER"
                        _demand(chained == ("anchor" in issuer) and chained == ("reason" not in issuer), "INVALID_PARTY_CREDENTIAL")
                    ltv = credential.get("ltv")
                    # A failed long-term validation request says why; an applied or not-provided one has no reason.
                    if ltv is not None:
                        _demand((ltv["status"] == "FAILED") == ("reason" in ltv), "INVALID_PARTY_CREDENTIAL")
                # A qualified level rests on the official list: only with a credential the list check found QUALIFIED.
                _demand(s["level"] != "QUALIFIED_SIGNATURE" or (s.get("credential") or {}).get("trustListCheck", {}).get("result") == "QUALIFIED", "INVALID_PARTY_SIGNATURE_LEVEL")

    check(record["deliveries"], "AGREEMENT")
    check(record["decisions"], "ACCEPTANCE")
    versions = spec.get("languageVersions")
    if versions is not None:
        languages = [v["language"] for v in versions["versions"]]
        # Ascending order of UTF-16 code units, as JavaScript compares strings; language tags are ASCII.
        _demand(all(language_tag(l) for l in languages) and len(set(languages)) == len(languages)
                and all(languages[i - 1] < languages[i] for i in range(1, len(languages))) and versions["precedence"] in languages
                and (spec["textLanguage"] is None or spec["textLanguage"] in languages), "INVALID_LANGUAGE_VERSIONS")


def _copy_part(part):
    return {"level": part["level"], "sources": [dict({"kind": s["kind"], "level": s["level"]},
                                                     **({"profile": {k: s["profile"][k] for k in ("id", "version", "digest")}} if "profile" in s else {}))
                                                for s in part["sources"]]}


def _met(achieved, r):
    out = {}
    if "agreed" in r:
        out["agreedMet"] = _rank(achieved) >= _rank(r["agreed"]["level"])
    if "recommended" in r:
        out["recommendedMet"] = _rank(achieved) >= _rank(r["recommended"]["level"])
    return out


def party_signing_report(record):
    spec = record["specification"]
    required = spec.get("signingRequirements")
    if required is None:
        return {}
    roles = {p["id"]: p["role"] for p in spec["parties"]}
    last_delivery = record["deliveries"][-1] if record["deliveries"] else None
    finals = [d for d in record["decisions"] if d["action"] in ("ACCEPT", "REJECT")]
    last_final = finals[-1] if finals else None
    rows = []
    for r in required:
        role = roles[r["partyId"]]
        agreement = next((a for a in record["agreements"] if a["party"] == role), None)
        stages = []
        for stage in ("AGREEMENT", "ACCEPTANCE"):
            if r["methodLevel"] is None or (stage == "ACCEPTANCE" and role != "SECOND_PARTY"):
                stages.append({"stage": stage, "status": "NOT_APPLICABLE"})
                continue
            row = last_delivery if stage == "AGREEMENT" else last_final
            if row is None:
                stages.append({"stage": stage, "status": "NOT_YET_RECORDED"})
                continue
            found = next((s for s in row.get("partySignatures", []) if s["partyId"] == r["partyId"] and s["stage"] == stage), None)
            achieved = found["level"] if found else "ACCOUNT_CONFIRMATION"
            entry = {"stage": stage, "status": "RECORDED", "objectId": row["reference"]["id"], "achievedLevel": achieved}
            if found:
                entry["evidenceRef"] = found["evidenceRef"]
                if "provider" in found:
                    p = found["provider"]
                    entry["provider"] = {"name": p["name"], "service": p["service"], "transactionId": p["transactionId"], "originalDigest": p["originalDigest"]}
            entry.update(_met(achieved, r))
            stages.append(entry)
        applicable = [s for s in stages if s["status"] != "NOT_APPLICABLE"]
        if agreement is None:
            overall = {"status": "NOT_DETERMINABLE", "reason": "PARTY_AGREEMENT_NOT_RECORDED"}
        elif any(s["status"] == "NOT_YET_RECORDED" for s in applicable):
            overall = {"status": "NOT_DETERMINABLE", "reason": "SIGNING_STAGE_NOT_YET_RECORDED"}
        else:
            achieved = min((s["achievedLevel"] for s in applicable), key=_rank) if applicable else "ACCOUNT_CONFIRMATION"
            overall = dict({"status": "DETERMINED", "achievedLevel": achieved}, **_met(achieved, r))
        out = {"partyId": r["partyId"], "role": role, "methodLevel": r["methodLevel"]}
        for name in ("agreed", "recommended"):
            if name in r:
                out[name] = _copy_part(r[name])
        if agreement is not None:
            out["agreementObjectId"] = agreement["id"]
        out["stages"] = stages
        out["overall"] = overall
        rows.append(out)
    return {"partySigning": rows}


_REGIONAL = ("PARTY_LOCATION", "GOVERNING_LAW", "TRANSACTION_TYPE")


def credentials_report(record):
    """Every party signature that claims a regional scheme, deliveries then decisions; ``evidenceRef`` links to ``partySigning``."""
    out = []
    for row in record["deliveries"] + record["decisions"]:
        for s in row.get("partySignatures", []):
            if "credential" not in s:
                continue
            c = s["credential"]["trustListCheck"]
            entry = {"partyId": s["partyId"], "stage": s["stage"], "objectId": row["reference"]["id"], "evidenceRef": s["evidenceRef"],
                     "scheme": s["credential"]["scheme"], "trustListResult": c["result"]}
            if "reason" in c:
                entry["reason"] = c["reason"]
            entry["checkedAt"] = c["checkedAt"]
            entry["checkedFor"] = c["checkedFor"]
            if "basis" in c:
                entry["basis"] = c["basis"]
            if "revocation" in c:
                r = c["revocation"]
                entry["revocation"] = {k: r[k] for k in ("status", "method", "reason", "checkedAt", "source", "responseDigest", "thisUpdate", "nextUpdate", "revokedAt") if k in r}
            if "snapshot" in c:
                snap = c["snapshot"]
                # The JSON reader keeps numbers as floats; the schema admits integers only, reported as integers.
                copy = {k: snap[k] for k in ("ref", "source", "sequenceNumber", "issuedAt", "nextUpdate", "fetchedAt")}
                copy["sequenceNumber"] = int(snap["sequenceNumber"])
                if "memberList" in snap:
                    member = snap["memberList"]
                    copy["memberList"] = {"territory": member["territory"], "sequenceNumber": int(member["sequenceNumber"]), "digest": member["digest"]}
                entry["snapshot"] = copy
            issuer = s["credential"].get("issuerCheck")
            if issuer is not None:
                found = {"result": issuer["result"]}
                if "reason" in issuer:
                    found["reason"] = issuer["reason"]
                found["checkedAt"] = issuer["checkedAt"]
                if "anchor" in issuer:
                    found["anchor"] = {k: issuer["anchor"][k] for k in ("subject", "sha256", "source")}
                entry["issuer"] = found
            ltv = s["credential"].get("ltv")
            if ltv is not None:
                entry["ltv"] = {k: ltv[k] for k in ("status", "reason", "checkedAt", "revocationData", "documentTimestamp") if k in ltv}
            out.append(entry)
    return {"credentials": out} if out else {}


def regional_profiles(record):
    """The legal context profile, then each profile a location, governing-law or transaction-type source cites, each once."""
    out = []

    def add(p):
        if p is not None and not any(x["id"] == p["id"] and x["version"] == p["version"] and x["digest"] == p["digest"] for x in out):
            out.append({"id": p["id"], "version": p["version"], "digest": p["digest"]})
    spec = record["specification"]
    add(spec.get("legalContext", {}).get("jurisdictionProfile"))
    for r in spec.get("signingRequirements", []):
        for name in ("agreed", "recommended"):
            for src in r.get(name, {}).get("sources", []):
                if src["kind"] in _REGIONAL:
                    add(src.get("profile"))
    return out


def regions_report(record, documents):
    """What was recorded under each referenced regional profile's rules. Facts only; never "valid in" a region."""
    refs = regional_profiles(record)
    if not refs:
        return {}
    parties = party_signing_report(record).get("partySigning", [])
    credentials = credentials_report(record).get("credentials", [])
    regions = []
    for ref in refs:
        doc = documents(ref)
        requirements = []
        for r in record["specification"].get("signingRequirements", []):
            for name, part in (("AGREED", r.get("agreed")), ("RECOMMENDED", r.get("recommended"))):
                for src in (part or {}).get("sources", []):
                    p = src.get("profile")
                    if src["kind"] not in _REGIONAL or p is None or (p["id"], p["version"], p["digest"]) != (ref["id"], ref["version"], ref["digest"]):
                        continue
                    overall = next((x["overall"] for x in parties if x["partyId"] == r["partyId"]), None)
                    entry = {"partyId": r["partyId"], "part": name, "kind": src["kind"], "level": src["level"]}
                    if overall is not None and overall["status"] == "DETERMINED":
                        entry["status"] = "MET" if _rank(overall["achievedLevel"]) >= _rank(src["level"]) else "NOT_MET"
                        entry["achievedLevel"] = overall["achievedLevel"]
                    else:
                        entry["status"] = "NOT_DETERMINABLE"
                    requirements.append(entry)
        if doc is None:
            regions.append({"profile": ref, "document": "REFERENCE_ONLY", "requirements": requirements})
            continue
        listed = doc.get("credentialSchemes") if isinstance(doc, dict) else None
        schemes = [x.get("id") for x in listed if isinstance(x, dict) and isinstance(x.get("id"), str)] if isinstance(listed, list) else []
        entry = {"profile": ref, "document": "VERIFIED"}
        if isinstance(doc.get("region"), str):
            entry["region"] = doc["region"]
        entry["requirements"] = requirements
        entry["credentials"] = [{k: c[k] for k in ("partyId", "stage", "evidenceRef", "scheme", "trustListResult")} for c in credentials if c["scheme"] in schemes]
        regions.append(entry)
    return {"regions": regions}
