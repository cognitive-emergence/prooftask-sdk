"""Agreed signing requirements, party signatures and language versions (TypeScript: party-signing.ts).

The report member ``partySigning`` states recorded facts only: for each agreed requirement, whether the act it names is recorded
and whether the level the issuer recorded reaches what was agreed.
"""

LEVELS = ("ACCOUNT_CONFIRMATION", "PARTY_HELD_KEY", "EXTERNAL_SIGNATURE", "QUALIFIED_SIGNATURE")


def _rank(level):
    return LEVELS.index(level) if level in LEVELS else -1


def _who(x):
    """The key of a party's act: by party id in a participation record (S40), by role otherwise."""
    return x.get("partyId", x["party"])


def check_signing_members(record, language_tag, _demand):
    """Semantic rules beyond the schema shape; ``_demand(ok, code)`` raises the verifier's failure."""
    spec = record["specification"]
    required = spec.get("signingRequirements") or []
    seen, roles, sided = set(), {p["id"]: p["role"] for p in spec["parties"]}, "participation" in spec

    def named(x):
        # Participation module: every requirement and signature names its party by id, with that party's role; otherwise none does.
        return ("partyId" in x and roles.get(x["partyId"]) == x["party"]) if sided else ("partyId" not in x and x["party"] != "THIRD_PARTY")
    for r in required:
        neutral = _rank(r["assurance"]) >= 0
        _demand(named(r) and (_who(r), r["act"]) not in seen and (r["act"] != "DELIVERY" or r["party"] == "FIRST_PARTY")
                and (r["act"] != "DECISION" or r["party"] == "SECOND_PARTY") and len(set(r["frameworks"])) == len(r["frameworks"])
                and ((neutral and not r["frameworks"]) or "profile" in r)
                and (not neutral or _rank(r["methodLevel"] or "ACCOUNT_CONFIRMATION") >= _rank(r["assurance"])), "INVALID_PARTY_SIGNING_REQUIREMENT")
        seen.add((_who(r), r["act"]))

    def check(rows, delivery):
        for row in rows:
            if "partySignatures" not in row:
                continue
            acts = set()
            for s in row["partySignatures"]:
                entry = next((r for r in required if _who(r) == _who(s) and r["act"] == s["act"]), None)
                # A delivery carries agreement signatures and the first party's delivery signature; a decision only its judging party's
                # (in a participation record: the delivering or deciding party that acted).
                own = not sided or s.get("partyId") == (row.get("actor") or {}).get("partyId")
                placed = (s["act"] == "AGREEMENT" or (s["act"] == "DELIVERY" and s["party"] == "FIRST_PARTY" and own)) if delivery \
                    else (s["act"] == "DECISION" and s["party"] == row.get("judgeParty") and own)
                _demand(named(s) and placed and (_who(s), s["act"]) not in acts and (entry is None or entry["methodLevel"] is not None), "INVALID_PARTY_SIGNATURE")
                acts.add((_who(s), s["act"]))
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
                    # A level is stated only with the format it belongs to (S22); any format value is accepted.
                    _demand("profile" not in credential or "format" in credential, "INVALID_PARTY_CREDENTIAL")
                    ltv = credential.get("ltv")
                    # A failed long-term validation request says why; an applied or not-provided one has no reason.
                    if ltv is not None:
                        _demand((ltv["status"] == "FAILED") == ("reason" in ltv), "INVALID_PARTY_CREDENTIAL")
                # A qualified level rests on the official list: only with a credential the list check found QUALIFIED.
                _demand(s["level"] != "QUALIFIED_SIGNATURE" or (s.get("credential") or {}).get("trustListCheck", {}).get("result") == "QUALIFIED", "INVALID_PARTY_SIGNATURE_LEVEL")

    check(record["deliveries"], True)
    check(record["decisions"], False)
    versions = spec.get("languageVersions")
    if versions is not None:
        languages = [v["language"] for v in versions["versions"]]
        # Ascending order of UTF-16 code units, as JavaScript compares strings; language tags are ASCII.
        _demand(all(language_tag(l) for l in languages) and len(set(languages)) == len(languages)
                and all(languages[i - 1] < languages[i] for i in range(1, len(languages))) and versions["precedence"] in languages
                and (spec["textLanguage"] is None or spec["textLanguage"] in languages), "INVALID_LANGUAGE_VERSIONS")


def _act_object(record, party, act, party_id=None):
    """The latest delivery for AGREEMENT and DELIVERY; the party's latest ACCEPT or REJECT decision for DECISION (by party id in a
    participation record)."""
    def mine(d):
        return party_id is None or d["actor"]["partyId"] == party_id
    if act == "DECISION":
        finals = [d for d in record["decisions"] if d.get("judgeParty") == party and mine(d) and d["action"] in ("ACCEPT", "REJECT")]
        return finals[-1] if finals else None
    rows = [d for d in record["deliveries"] if act == "AGREEMENT" or mine(d)]
    return rows[-1] if rows else None


def party_signing_report(record):
    """One entry per agreed requirement (TypeScript: partySigningReport): NOT_YET_RECORDED, or MET / NOT_MET against the agreed
    assurance (a neutral level by order, an assurance class by the class the signature names, named schemes by its credential)."""
    required = record["specification"].get("signingRequirements")
    if required is None:
        return {}
    rows = []
    for r in required:
        row = _act_object(record, r["party"], r["act"], r.get("partyId"))
        entry = {"party": r["party"], **({"partyId": r["partyId"]} if "partyId" in r else {}), "act": r["act"], "assurance": r["assurance"]}
        if row is None:
            entry["status"] = "NOT_YET_RECORDED"
            rows.append(entry)
            continue
        found = next((s for s in row.get("partySignatures", []) if _who(s) == _who(r) and s["act"] == r["act"]), None)
        achieved = found["level"] if found else "ACCOUNT_CONFIRMATION"
        met = _rank(achieved) >= _rank(r["assurance"]) if _rank(r["assurance"]) >= 0 else (found is not None and found.get("assuranceClass") == r["assurance"])
        met = met and (not r["frameworks"] or (found is not None and "credential" in found and found["credential"]["scheme"] in r["frameworks"]))
        entry.update({"status": "MET" if met else "NOT_MET", "objectId": row["reference"]["id"], "achievedLevel": achieved})
        if found:
            entry["evidenceRef"] = found["evidenceRef"]
        rows.append(entry)
    return {"partySigning": rows}


def credentials_report(record):
    """Every party signature that claims a regional scheme, deliveries then decisions; ``evidenceRef`` links to ``partySigning``."""
    out = []
    for row in record["deliveries"] + record["decisions"]:
        for s in row.get("partySignatures", []):
            if "credential" not in s:
                continue
            c = s["credential"]["trustListCheck"]
            entry = {"party": s["party"], "act": s["act"], "objectId": row["reference"]["id"], "evidenceRef": s["evidenceRef"],
                     "scheme": s["credential"]["scheme"]}
            for key in ("format", "profile"):
                if key in s["credential"]:
                    entry[key] = s["credential"][key]
            entry["trustListResult"] = c["result"]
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
    """The legal context profile, then the profile each agreed requirement cites, each once."""
    out = []

    def add(p):
        if p is not None and not any(x["id"] == p["id"] and x["version"] == p["version"] and x["digest"] == p["digest"] for x in out):
            out.append({"id": p["id"], "version": p["version"], "digest": p["digest"]})
    spec = record["specification"]
    add(spec.get("legalContext", {}).get("jurisdictionProfile"))
    for r in spec.get("signingRequirements", []):
        add(r.get("profile"))
    return out


def regions_report(record, documents):
    """What was recorded under each referenced regional profile's rules. Facts only; never "valid in" a region."""
    refs = regional_profiles(record)
    if not refs:
        return {}
    signing = party_signing_report(record).get("partySigning", [])
    credentials = credentials_report(record).get("credentials", [])
    regions = []
    for ref in refs:
        doc = documents(ref)
        requirements = []
        for r, found in zip(record["specification"].get("signingRequirements", []), signing):
            p = r.get("profile")
            if p is None or (p["id"], p["version"], p["digest"]) != (ref["id"], ref["version"], ref["digest"]):
                continue
            entry = {"party": r["party"], "act": r["act"], "assurance": r["assurance"], "status": found["status"]}
            if "achievedLevel" in found:
                entry["achievedLevel"] = found["achievedLevel"]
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
        entry["credentials"] = [{k: c[k] for k in ("party", "act", "evidenceRef", "scheme", "trustListResult")} for c in credentials if c["scheme"] in schemes]
        regions.append(entry)
    return {"regions": regions}


def validation_material_named(s):
    """The digests the record names for one signature's checks, in order (TypeScript: validationMaterialNamed)."""
    c = s.get("credential")
    if c is None:
        return []
    t = c["trustListCheck"]
    r = t.get("revocation") or {}
    out = []
    if "snapshot" in t:
        out.append(("TRUST_LIST", t["snapshot"]["ref"]))
        if "memberList" in t["snapshot"]:
            out.append(("MEMBER_LIST", t["snapshot"]["memberList"]["digest"]))
    if "responseDigest" in r:
        out.append(("CRL" if r.get("method") == "CRL" else "OCSP_RESPONSE", r["responseDigest"]))
    out.extend(("CERTIFICATE", d) for d in t.get("fetchedIntermediates", []))
    if "anchor" in (c.get("issuerCheck") or {}):
        out.append(("CERTIFICATE", c["issuerCheck"]["anchor"]["sha256"]))
    # S22: the checked certificate path, signer first.
    out.extend(("CERTIFICATE", d) for d in c.get("certificatePath", []))
    return out
