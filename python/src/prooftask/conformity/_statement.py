"""Evidence statement: one printable, self-contained HTML document that renders a verified Conformity record for a reader
without cryptography background. A line-by-line port of the evidence statement of the JavaScript verifiers: the browser
bundle, the command-line verifier (verify-conformity.mjs --statement) and this module render the same text byte for byte. The text table text/evidence-statement-text.json is the same file (copied, not a standard).

The statement is a pure function of the verification report and of the record the same verification resolved from the
same signed bytes. An INVALID report yields a statement that shows no record content. Facts only: recorder times are
labelled as such, a time-stamp shows "existed no later than" only, a region entry states what was recorded under that
profile's rules (never validity in the region), and nothing is a legal conclusion.
"""
import hashlib
import json
import os
import re

from . import _issuer_history, _translations
from ._json import InputError, canonical_bytes, decode_utf8, parse_text
from ._sessions import PRIVATE_CONTENT
from .verifier import PACKAGE, Fail, KeyPolicy, REASONS, _fail, b64url_decode, canonical_time, parse_presentation, verify_artifact, verify_record_jwt

STATEMENT_LOCALES = ("en", "zh-CN", "ja", "ko", "ar", "es", "pt-BR")
STATEMENT_SCHEMA = "prooftask.evidence-statement/v1"
SEALED = "pt-sealed:1:"
PUBLIC_ORIGIN = "https://prooftask.com"
SDK_REPOSITORY = "https://github.com/cognitive-emergence/prooftask-sdk"
WRAPPERS = ("prooftask.result-review/v1", "prooftask.buyer-record-review/v1", "prooftask.participation-copy/v1")

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "text", "evidence-statement-text.json"), "rb") as _handle:
    _CATALOG = json.loads(_handle.read().decode("utf-8"))
TEXT = {k: v for k, v in _CATALOG.items() if k != "style"}
CSS = _CATALOG["style"]
_PLACEHOLDER = re.compile(r"\{([a-zA-Z]+)\}")


def esc(value):
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;")


def latin_token(text):
    """Printable ASCII only (JavaScript: /^[\\x20-\\x7e]*$/)."""
    return all(" " <= c <= "~" for c in text)


# Unicode first-strong isolate and pop: keeps an identifier in a plain-text title in its own direction.
FSI, PDI = "\u2068", "\u2069"


def text_of(value):
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool) and float(value).is_integer() and abs(value) <= 9007199254740991:
        return str(int(value))
    return ""


def is_object(value):
    return isinstance(value, dict)


def items(value):
    return value if isinstance(value, list) else []


def g(value, *keys):
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def first(*values):
    """JavaScript `a ?? b ?? c`."""
    for value in values:
        if value is not None:
            return value
    return None


class Writer:
    def __init__(self, locale):
        self.locale = locale if locale in STATEMENT_LOCALES else "en"

    def t(self, key, params=None):
        params = params or {}
        template = first(TEXT.get(self.locale, {}).get(key), TEXT["en"].get(key), key)
        return _PLACEHOLDER.sub(lambda m: params.get(m.group(1), ""), template)

    def v(self, value):
        """A recorded value, isolated for bidirectional text. Printable ASCII (identifiers, fingerprints, URLs, dates,
        numbers, codes) is always left to right; any other value takes its direction from its text."""
        text = text_of(value)
        if text.startswith(SEALED):
            return '<i class="sealed">' + self.t("value.sealed") + "</i>"
        return '<bdi class="v"' + (' dir="ltr"' if latin_token(text) else "") + ' translate="no">' + esc(text) + "</bdi>"

    def label(self, prefix, value):
        key = prefix + "." + text_of(value)
        return self.t(key) if key in TEXT["en"] else self.v(value)

    def row(self, label_key, value):
        return '<tr><th scope="row">' + self.t(label_key) + "</th><td>" + value + "</td></tr>"


def p(html, cls=""):
    return "<p" + (' class="' + cls + '"' if cls else "") + ">" + html + "</p>"


def facts(rows):
    return '<table class="facts"><tbody>' + "".join(rows) + "</tbody></table>" if rows else ""


def table(w, head_keys, rows):
    return ('<table class="grid"><thead><tr>' + "".join('<th scope="col">' + w.t(k) + "</th>" for k in head_keys) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join("<td>" + c + "</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table>")


def section(ident, heading, body):
    return '<section id="' + ident + '"><h2>' + heading + "</h2>\n" + body + "</section>\n"


def party_name(record, party_id):
    for party in items(g(record, "specification", "parties")):
        if g(party, "id") == party_id:
            return party.get("name")
    return ""


def party_role(record, party_id):
    for party in items(g(record, "specification", "parties")):
        if g(party, "id") == party_id:
            return party.get("role")
    return ""


def party_heading(w, record, party_id, role):
    name = text_of(party_name(record, party_id))
    return w.label("role", role) + (" · " + w.v(name) if name else "")


def profile_text(w, profile):
    return w.t("profile.reference", {"id": w.v(profile.get("id")), "version": w.v(profile.get("version"))}) if is_object(profile) else ""


def met_text(w, value):
    if value is True:
        return '<b class="met">' + w.t("result.met") + "</b>"
    if value is False:
        return '<b class="not-met">' + w.t("result.notMet") + "</b>"
    return w.t("value.none")


_SIGNING_LEVELS = ("ACCOUNT_CONFIRMATION", "PARTY_HELD_KEY", "EXTERNAL_SIGNATURE", "QUALIFIED_SIGNATURE")


def party_id_of_role(record, role):
    for party in items(g(record, "specification", "parties")):
        if g(party, "role") == role:
            return party.get("id")
    return ""


def requirement_of(record, r):
    """The signed requirement a report entry names (party and act)."""
    for x in items(g(record, "specification", "signingRequirements")):
        if g(x, "party") == g(r, "party") and g(x, "act") == g(r, "act"):
            return x
    return None


def assurance_text(w, record, r):
    """An agreed requirement: its assurance, the schemes it names, and as a note its origin, the party's method and the rules it cites."""
    spec = requirement_of(record, r)
    assurance = g(r, "assurance")
    level = w.label("level", assurance) if assurance in _SIGNING_LEVELS else w.v(assurance)
    frameworks = ", ".join(w.v(f) for f in items(g(spec, "frameworks")))
    note = ""
    if is_object(spec):
        parts = [w.label("source", spec.get("origin")),
                 w.t("signing.method") + ": " + (w.t("signing.noSigningStep") if "methodLevel" in spec and spec["methodLevel"] is None else w.label("level", spec.get("methodLevel")))]
        if is_object(spec.get("profile")):
            parts.append(profile_text(w, spec["profile"]))
        note = "<br>".join(parts)
    return level + (" · " + frameworks if frameworks else "") + ('<br><span class="note">' + note + "</span>" if note else "")


def requirement_status(w, status):
    if status == "MET":
        return met_text(w, True)
    if status == "NOT_MET":
        return met_text(w, False)
    return w.label("stageStatus", status)


def provider_entries(record, role):
    out = []
    for o in items(g(record, "deliveries")) + items(g(record, "decisions")):
        for s in items(g(o, "partySignatures")):
            if g(s, "party") == role and is_object(g(s, "provider")):
                out.append({"act": s.get("act"), "provider": s["provider"]})
    return out


def agreement_extension(record):
    value = g(record, "specification", "extensions", "com.prooftask.agreement")
    return value if is_object(value) else None


def issuer_termination(record):
    """A termination the issuer states in its signed record extension com.prooftask.snapshot; the record's own current state is
    then the last state before the termination."""
    snapshot = g(record, "extensions", "com.prooftask.snapshot")
    result = snapshot.get("resultRecord") if is_object(snapshot) else None
    if not is_object(result) or result.get("outcome") != "TERMINATED":
        return None
    return "UNANSWERED" if result.get("terminationBasis") == "UNANSWERED" else "MUTUAL"


def header(w, inp):
    report, record = inp["report"], inp["record"]
    status = text_of(g(report, "status"))
    rows = [w.row("header.result", w.label("status", status)), w.row("header.checkedAt", w.v(inp["checkedAt"]))]
    if record:
        rows += [w.row("header.recordId", w.v(g(record, "identity", "resultId"))), w.row("header.issuer", w.v(report.get("issuer"))),
                 w.row("header.issuedAt", w.v(g(record, "issuance", "issuedAt")) + " " + '<span class="note">' + w.t("time.recorderDeclared") + "</span>"),
                 w.row("header.fingerprint", w.v(first(inp["recordFingerprint"], ""))), w.row("header.state", w.v(g(record, "current", "state")))]
        if issuer_termination(record):
            rows.append(w.row("header.outcome", w.t("outcome.TERMINATED." + issuer_termination(record)) + '<br><span class="note">' + w.t("outcome.source") + "</span>"))
        rows += [w.row("header.disclosures", w.t("header.disclosuresValue", {"disclosed": w.v(g(report, "disclosures", "disclosed")),
                                                                              "total": w.v(g(report, "disclosures", "total"))}))]
    out = "<header><h1>" + w.t("title") + "</h1>\n" + p(w.t("subtitle"), "lead")
    if w.locale != "en":
        out += p(w.t("translationNote"), "notice")
    out += facts(rows)
    reasons = items(g(report, "reasons"))
    if status == "INVALID":
        out += ('<div class="refusal" role="alert"><h2>' + w.t("invalid.heading") + "</h2>"
                + p(w.t("invalid.body", {"reason": w.v(first(reasons[0] if reasons else None, ""))})) + "</div>")
    elif not record:
        out += '<div class="refusal" role="alert"><h2>' + w.t("notRecord.heading") + "</h2>" + p(w.t("notRecord.body")) + "</div>"
    elif status == "INDETERMINATE":
        out += p(w.t("indeterminate.body", {"reasons": ", ".join(w.v(r) for r in reasons if isinstance(r, str)
                                                               and (r.startswith("ISSUER_KEY") or r.startswith("HISTORICAL_KEY")))}), "notice")
    elif status == "PARTIAL_DISCLOSURE":
        out += p(w.t("partial.body"), "notice")
    if record and is_object(record.get("noDecision")):
        out += p(w.t("noDecisionRecord.notice"), "notice")
    if record and is_object(record.get("nonDelivery")):
        out += p(w.t("nonDeliveryRecord.notice"), "notice")
    if record and isinstance(record.get("terminationNotices"), list):
        out += p(w.t("terminationNotice.notice"), "notice")
    if record and any(is_object(d) and is_object(d.get("afterDeliveryDeadline")) for d in items(record.get("deliveries"))):
        out += p(w.t("lateDelivery.notice"), "notice")
    if record and any(is_object(d) and is_object(d.get("afterReviewDeadline")) for d in items(record.get("decisions"))):
        out += p(w.t("lateDecision.notice"), "notice")
    if record and any(is_object(d) and d.get("acceptedWithoutFileMatch") is True for d in items(record.get("decisions"))):
        out += p(w.t("fileMatch.notice"), "notice")
    # Decision standing (record limitations): a withdrawn or contested decision is said first.
    limitations = items(record.get("limitations")) if record else []
    # S45: a record that supersedes earlier records says so first; the earlier records stay signed and unchanged.
    supersedes = items(record.get("supersedes")) if record else []
    if supersedes:
        corrects = any(is_object(s) and s.get("reason") == "ISSUER_CORRECTION" for s in supersedes)
        out += p(w.t("standing.corrects" if corrects else "standing.supersedes"), "notice")
    if "DECISION_WITHDRAWN" in limitations:
        out += p(w.t("standing.withdrawn"), "notice")
    for party in ("FIRST_PARTY", "SECOND_PARTY"):
        if "DECISION_CONTESTED_BY_" + party in limitations:
            out += p(w.t("standing.contested", {"party": w.label("role", party)}), "notice")
    return out + "</header>\n"


def about(w, record):
    body = p(w.t("about.what")) + p(w.t("about.facts")) + p(w.t("about.files"))
    if PRIVATE_CONTENT in items(record.get("critical")):
        body += p(w.t("about.private"), "notice")
    return section("about", w.t("about.heading"), body)


def agreed_text(w, value, spec):
    """S27: agreed text in the direction the specification states (ltr or rtl); otherwise as v."""
    html, direction = w.v(value), g(spec, "textDirection")
    plain = '<bdi class="v" translate="no">'
    return '<bdi class="v" dir="' + direction + '" translate="no">' + html[len(plain):] if direction in ("ltr", "rtl") and html.startswith(plain) else html


def agreement_section(w, report, record):
    spec = first(record.get("specification"), {})
    ext = agreement_extension(record)
    body = table(w, ["parties.role", "parties.name", "parties.id"],
                 [[w.label("role", g(party, "role")), w.v(g(party, "name")), w.v(g(party, "id"))] for party in items(g(spec, "parties"))])
    rows = []
    if ext and isinstance(ext.get("title"), str):
        rows.append(w.row("agreement.title", agreed_text(w, ext["title"], spec)))
    rows += [w.row("agreement.reference", w.t("agreement.referenceValue", {"id": w.v(g(spec, "reference", "id")), "version": w.v(g(spec, "reference", "version"))})),
             w.row("agreement.fingerprint", w.v(g(spec, "reference", "digest")))]
    rows.append(w.row("agreement.criteria", "<br>".join(w.v(g(c, "id")) + ": " + agreed_text(w, g(c, "title"), spec) for c in items(g(spec, "criteria"))) or w.t("value.none")))
    references = items(g(spec, "externalReferences"))
    if references:
        rows.append(w.row("agreement.externalReferences", "<br>".join((w.v(r["label"]) + ": " if isinstance(g(r, "label"), str) else "") + w.v(g(r, "id")) + " (" + w.v(g(r, "scheme")) + ")" for r in references)))
    # The settlement terms the parties stated, read from the signed agreement; a statement only, never a payment fact.
    settlement = ext.get("settlementTerms") if ext and is_object(ext.get("settlementTerms")) else None
    if settlement:
        def payment_line(x):
            after = text_of(g(x, "after"))
            fact = (w.t("settlement.after." + after, {"obligation": w.v(g(x, "obligation")), "date": w.v(g(x, "date"))})
                    if ("settlement.after." + after) in TEXT["en"] else w.v(g(x, "after")))
            days = g(x, "withinDays")
            whole = isinstance(days, (int, float)) and not isinstance(days, bool) and float(days).is_integer()
            return (w.v(g(x, "id")) + ": " + w.v(g(x, "amount")) + " " + w.v(settlement.get("currency")) + " — " + fact
                    + (", " + w.t("settlement.within", {"days": w.v(days)}) if whole else ""))
        rows.append(w.row("agreement.settlement", "<br>".join(
            [w.t("settlement.total") + ": " + w.v(settlement.get("amount")) + " " + w.v(settlement.get("currency"))]
            + [payment_line(x) for x in items(settlement.get("payments"))]
            + ['<span class="note">' + w.t("settlement.note") + "</span>"])))
    if isinstance(g(spec, "timeZone"), str):
        rows.append(w.row("agreement.timeZone", w.v(spec["timeZone"])))
    rows.append(w.row("agreement.terms", w.t("agreement.termsValue", {"terms": w.v(g(spec, "acceptanceTerms", "terms")),
                                                                      "window": w.v(g(spec, "acceptanceTerms", "judgmentWindow")),
                                                                      "notice": w.v(g(spec, "acceptanceTerms", "defectNotificationPeriod"))})))
    if isinstance(g(spec, "textLanguage"), str):
        rows.append(w.row("agreement.language", w.v(spec["textLanguage"])))
    lv = g(spec, "languageVersions")
    if is_object(lv):
        rows.append(w.row("agreement.languageVersions", w.t("agreement.languageVersionsValue", {
            "versions": "<br>".join(w.v(g(x, "language")) + " " + w.v(g(x, "digest")) for x in items(lv.get("versions"))), "precedence": w.v(lv.get("precedence"))})))
    if isinstance(g(spec, "actorRequirements"), list):
        rows.append(w.row("agreement.actorRequirements", "<br>".join(
            w.label("role", g(r, "party")) + ": " + w.label("kind", g(r, "act")) + " — " + w.label("actorRule", g(r, "rule")) for r in spec["actorRequirements"])))
    if g(spec, "fileMatchBeforeAcceptance") == "NOT_REQUIRED":
        rows.append(w.row("agreement.fileMatch", w.t("fileMatch.notRequired")))
    if ext and isinstance(ext.get("transactionType"), str):
        rows.append(w.row("agreement.transactionType", w.label("transactionType", ext["transactionType"])))
    tc = g(ext, "legalContext", "transactionContext")
    law = g(tc, "governingLaw")
    if is_object(law):
        rows.append(w.row("agreement.governingLaw", w.v(law.get("jurisdiction")) + (" · " + w.v(law["detail"]) if isinstance(law.get("detail"), str) else "")))
    dispute = g(tc, "disputeResolution")
    if is_object(dispute):
        steps = dispute["steps"] if isinstance(dispute.get("steps"), list) else [dispute]
        rows.append(w.row("agreement.disputes", "<br>".join(
            w.label("dispute", s.get("method") if is_object(s) else None) + (" · " + w.v(s["forum"]) if is_object(s) and isinstance(s.get("forum"), str) else "")
            + (" · " + w.v(s["seat"]) if is_object(s) and isinstance(s.get("seat"), str) else "") for s in steps)))
    jp = g(report, "jurisdictionProfile")
    if is_object(jp):
        rows.append(w.row("agreement.legalProfile", profile_text(w, jp) + "<br>" + w.v(jp.get("digest")) + "<br>" + w.label("profileDocument", jp.get("status"))))
        if items(jp.get("citedRules")):
            rows.append(w.row("agreement.citedRules", "<br>".join(w.v(g(r, "pointer")) + " · " + w.label("ruleReview", g(r, "review"))
                                                                 + (" · " + w.v(r["reviewedAt"]) if isinstance(g(r, "reviewedAt"), str) else "")
                                                                 + (" · " + w.v(r["reviewRef"]) if isinstance(g(r, "reviewRef"), str) else "") for r in items(jp["citedRules"]))))
    body += facts(rows)
    agreed = [[w.label("role", g(a, "party")), w.v(g(a, "recordedAt")), w.v(g(a, "actor", "id"))] for a in items(record.get("agreements"))]
    if agreed:
        body += "<h3>" + w.t("agreement.confirmations") + "</h3>" + table(w, ["parties.role", "chronology.recorderTime", "identity.account"], agreed)
    documents = g(ext, "legalContext", "documents")
    if is_object(documents):
        found = []
        for key in documents:
            d = documents[key]
            if not is_object(d) or not isinstance(d.get("text"), str):
                continue
            found.append('<div class="document"><h4>' + w.label("document", key) + "</h4>"
                         + facts([w.row("document.reference", w.v(d.get("reference"))), w.row("document.version", w.v(d.get("version"))), w.row("document.digest", w.v(d.get("digest")))])
                         + '<blockquote dir="auto" translate="no">' + (w.v(d["text"]) if d["text"].startswith(SEALED) else esc(d["text"])) + "</blockquote></div>")
        if found:
            body += "<h3>" + w.t("agreement.documents") + "</h3>" + p(w.t("agreement.documentsNote")) + "".join(found)
    return section("agreement", w.t("agreement.heading"), body)


def party_signing_section(w, report, record):
    requirements, credentials = items(g(report, "partySigning")), items(g(report, "credentials"))
    roles = [role for role in ("FIRST_PARTY", "SECOND_PARTY") if any(g(r, "party") == role for r in requirements)
             or any(g(c, "party") == role for c in credentials) or provider_entries(record, role)]
    if not roles:
        return section("signing", w.t("signing.heading"), p(w.t("signing.none")))
    body = p(w.t("signing.intro")) + p(w.t("signing.levels"), "note")
    for role in roles:
        body += '<div class="party"><h3>' + party_heading(w, record, party_id_of_role(record, role), role) + "</h3>"
        mine = [r for r in requirements if g(r, "party") == role]
        body += table(w, ["signing.stage", "signing.agreed", "regions.recorded", "signing.achieved", "signing.evidence"], [[
            w.label("stage", g(r, "act")), assurance_text(w, record, r), requirement_status(w, g(r, "status")),
            w.label("level", r["achievedLevel"]) if isinstance(g(r, "achievedLevel"), str) else w.t("value.none"),
            w.v(r["evidenceRef"]) if isinstance(g(r, "evidenceRef"), str) else w.t("value.none")] for r in mine]) if mine else p(w.t("signing.noneAgreed"))
        for c in credentials:
            if g(c, "party") == role:
                body += credential_block(w, c)
        for s in provider_entries(record, role):
            body += provider_block(w, s)
        body += "</div>"
    body += p(w.t("signing.notMetNote"), "note")
    return section("signing", w.t("signing.heading"), body)


def provider_block(w, s):
    v = g(s, "provider")
    return ('<div class="credential"><h4>' + w.t("provider.heading", {"stage": w.label("stage", g(s, "act"))}) + "</h4>"
            + facts([w.row("provider.name", w.v(g(v, "name")) + " · " + w.v(g(v, "service"))), w.row("provider.transaction", w.v(g(v, "transactionId"))),
                     w.row("provider.original", w.v(g(v, "originalDigest")))])
            + p(w.t("provider.note"), "note") + "</div>")


def credential_block(w, c):
    s = g(c, "snapshot")
    rows = [w.row("credential.scheme", w.v(g(c, "scheme"))),
            w.row("credential.result", w.label("trustList", g(c, "trustListResult")) + (" · " + w.v(c["reason"]) if isinstance(g(c, "reason"), str) else "")),
            w.row("credential.checkedFor", w.v(g(c, "checkedFor"))), w.row("credential.checkedAt", w.v(g(c, "checkedAt")))]
    if is_object(s):
        rows += [w.row("credential.snapshot", w.t("credential.snapshotValue", {"source": w.v(s.get("source")), "sequence": w.v(s.get("sequenceNumber")),
                                                                              "issued": w.v(s.get("issuedAt")),
                                                                              "next": w.t("value.none") if "nextUpdate" in s and s["nextUpdate"] is None else w.v(s.get("nextUpdate")),
                                                                              "fetched": w.v(s.get("fetchedAt"))})),
                 w.row("credential.snapshotRef", w.v(s.get("ref")))]
        member = s.get("memberList")
        if is_object(member):
            rows.append(w.row("credential.memberList", w.t("credential.memberListValue", {"territory": w.v(member.get("territory")),
                                                                                          "sequence": w.v(member.get("sequenceNumber")), "digest": w.v(member.get("digest"))})))
    if isinstance(g(c, "basis"), str):
        rows.insert(4, w.row("credential.basis", w.label("basis", c["basis"])))
    r = g(c, "revocation")
    if is_object(r):
        status = w.label("revocation", r.get("status"))
        if r.get("status") == "UNDETERMINED":
            value = w.t("credential.revocationUndetermined", {"status": status, "reason": w.v(r.get("reason")), "checked": w.v(r.get("checkedAt"))})
        else:
            value = w.t("credential.revocationValue", {"status": status, "method": w.v(r.get("method")), "source": w.v(r.get("source")), "thisUpdate": w.v(r.get("thisUpdate")),
                                                      "next": w.t("value.none") if "nextUpdate" in r and r["nextUpdate"] is None else w.v(r.get("nextUpdate")),
                                                      "checked": w.v(r.get("checkedAt"))})
            if isinstance(r.get("revokedAt"), str):
                value += " · " + w.v(r["revokedAt"])
        rows.append(w.row("credential.revocation", value))
        if isinstance(r.get("responseDigest"), str):
            rows.append(w.row("credential.revocationResponse", w.v(r["responseDigest"])))
    # Government signing services without a trust list: the certificate authority check and the published certificate reached.
    issuer = g(c, "issuer")
    if is_object(issuer):
        rows.append(w.row("credential.authorityResult", w.label("authorityCheck", issuer.get("result"))
                          + (" · " + w.v(issuer["reason"]) if isinstance(issuer.get("reason"), str) else "")))
        anchor = issuer.get("anchor")
        if is_object(anchor):
            rows.append(w.row("credential.authorityCertificate", w.t("credential.authorityCertificateValue", {
                "subject": w.v(anchor.get("subject")), "source": w.v(anchor.get("source")), "digest": w.v(anchor.get("sha256"))})))
    # Long-term validation: the request outcome and what the kept original carries, as found in the file.
    ltv = g(c, "ltv")
    if is_object(ltv):
        rows.append(w.row("credential.ltv", w.label("ltvStatus", ltv.get("status"))
                          + (" · " + w.v(ltv["reason"]) if isinstance(ltv.get("reason"), str) else "")))
        rows.append(w.row("credential.ltvMaterial", w.t("credential.ltvMaterialValue", {
            "revocation": w.label("presence", ltv.get("revocationData")), "timestamp": w.label("presence", ltv.get("documentTimestamp"))})))
    result = g(c, "trustListResult")
    meaning = "OPERATOR_PINNED" if g(c, "basis") == "OPERATOR_PINNED" else result if result in ("QUALIFIED", "NOT_QUALIFIED", "UNDETERMINED") else "UNDETERMINED"
    return ('<div class="credential"><h4>' + w.t("credential.heading", {"stage": w.label("stage", g(c, "act"))}) + "</h4>" + facts(rows)
            + p(w.t("credentialMeaning." + meaning) + " " + w.t("credential.notRefetchedRevocation" if is_object(r) else "credential.notRefetched"), "note")
            + (p(w.t("credential.authorityMeaning"), "note") if is_object(issuer) else "")
            + (p(w.t("credential.ltvMeaning"), "note") if is_object(ltv) else "") + "</div>")


def regions_section(w, report, record):
    regions = items(g(report, "regions"))
    if not regions:
        return ""
    body = p(w.t("regions.intro"))
    for r in regions:
        body += '<div class="region"><h3>' + (w.v(r["region"]) + " · " if isinstance(g(r, "region"), str) else "") + profile_text(w, g(r, "profile")) + "</h3>"
        body += facts([w.row("regions.digest", w.v(g(r, "profile", "digest"))), w.row("regions.document", w.label("regionDocument", g(r, "document")))])
        requirements = items(g(r, "requirements"))
        body += table(w, ["regions.party", "signing.stage", "signing.agreed", "regions.recorded", "regions.achieved"], [[
            party_heading(w, record, party_id_of_role(record, g(x, "party")), g(x, "party")), w.label("stage", g(x, "act")), assurance_text(w, record, x),
            requirement_status(w, g(x, "status")),
            w.label("level", x["achievedLevel"]) if isinstance(g(x, "achievedLevel"), str) else w.t("value.none")] for x in requirements]) if requirements else p(w.t("regions.noRequirements"))
        credentials = items(g(r, "credentials"))
        if g(r, "document") == "VERIFIED":
            body += ("<h4>" + w.t("regions.credentials") + "</h4>" + table(w, ["regions.party", "signing.stage", "credential.scheme", "credential.result"], [[
                party_heading(w, record, party_id_of_role(record, g(c, "party")), g(c, "party")), w.label("stage", g(c, "act")), w.v(g(c, "scheme")),
                w.label("trustList", g(c, "trustListResult"))] for c in credentials]) if credentials else p(w.t("regions.noCredentials")))
        body += "</div>"
    return section("regions", w.t("regions.heading"), body)


def row_time(w, report, history, index):
    heads = items(g(report, "anchors", "eventHeads"))
    digest = g(history[index], "eventDigest")
    own, start = -1, -1
    for i in range(len(heads)):
        if g(heads[i], "eventHash") == digest and own < 0:
            own = i
    if own >= 0:
        start = own
    else:
        i = 0
        while i < len(heads) and start < 0:
            for j in range(index + 1, len(history)):
                if g(heads[i], "eventHash") == g(history[j], "eventDigest") and g(heads[i], "hashMatches") is True:
                    start = i
                    break
            i += 1
    parts = []
    head = heads[own] if own >= 0 else None
    if head is not None and head.get("hashMatches") is True and isinstance(head.get("existedNoLaterThan"), str):
        return w.t("time.direct", {"time": w.v(head["existedNoLaterThan"]), "tsa": w.v(first(g(head, "time", "tsa"), "")),
                                   "assurance": w.label("assurance", first(head.get("assurance"), g(head, "time", "assurance"), ""))})
    if head is not None and g(head, "time", "status") == "FAILED":
        parts.append(w.t("time.failed"))
    elif head is not None and head.get("hashMatches") is not True:
        parts.append(w.t("time.hashMismatch"))
    elif head is not None and g(head, "time", "status") == "VERIFIED":
        parts.append(w.t("time.notCounted"))
    best = None
    if start >= 0:
        for i in range(start, len(heads)):
            h = heads[i]
            if g(h, "hashMatches") is True and isinstance(g(h, "existedNoLaterThan"), str) and (best is None or h["existedNoLaterThan"] < best["existedNoLaterThan"]):
                best = h
    if best:
        parts.append(w.t("time.chain", {"time": w.v(best["existedNoLaterThan"]), "event": w.v(best.get("eventId"))}))
    elif isinstance(g(report, "anchors", "earliestIndependentTime"), str):
        parts.append(w.t("time.record", {"time": w.v(report["anchors"]["earliestIndependentTime"])}))
    else:
        parts.append(w.t("time.none"))
    return "<br>".join(parts)


def event_details(w, record, row):
    ident, kind = g(row, "objectId"), g(row, "kind")
    lines = [w.t("chronology.eventFingerprint", {"digest": w.v(g(row, "eventDigest"))})]

    def signatures(o):
        for s in items(g(o, "partySignatures")):
            lines.append(w.t("chronology.signature", {"party": party_heading(w, record, party_id_of_role(record, g(s, "party")), g(s, "party")),
                                                      "level": w.label("level", g(s, "level")), "ref": w.v(g(s, "evidenceRef"))}))
    if kind == "AGREEMENT":
        for a in items(record.get("agreements")):
            if g(a, "id") == ident:
                return w.t("event.agreement"), w.label("role", a.get("party")) + "<br>" + w.v(g(a, "actor", "id")), "<br>".join(lines)
    if kind == "DELIVERY":
        for d in items(record.get("deliveries")):
            if g(d, "reference", "id") == ident:
                ext = g(d, "extensions", "com.prooftask.delivery")
                files = []
                for item in items(ext.get("items") if is_object(ext) else None):
                    for f in items(g(item, "files")):
                        files.append(w.t("chronology.file", {"name": w.v(g(f, "name")), "digest": w.v(g(f, "sha256"))}))
                lines.append(w.t("chronology.files") + "<br>" + "<br>".join(files) if files else w.t("chronology.manifest", {"digest": w.v(d.get("manifestDigest"))}))
                signatures(d)
                return (w.t("event.delivery", {"version": w.v(g(d, "reference", "version"))}),
                        w.label("role", party_role(record, g(d, "actor", "partyId"))) + "<br>" + w.v(g(d, "actor", "id")), "<br>".join(lines))
    if kind in ("DECISION", "EVALUATION"):
        for d in items(record.get("decisions")):
            if g(d, "reference", "id") == ident:
                for c in items(d.get("criteria")):
                    lines.append(w.t("chronology.criterion", {"criterion": w.v(g(c, "criterionId")), "verdict": w.label("verdict", g(c, "verdict"))}))
                    for i in items(g(c, "issues")):
                        lines.append(w.t("chronology.issue", {"description": w.v(g(i, "description")), "party": responsible(w, g(i, "responsibleParty")),
                                                              "due": w.v(g(i, "dueDate"))}))
                if isinstance(d.get("note"), str) and d["note"]:
                    lines.append(w.t("chronology.reason", {"note": w.v(d["note"])}))
                signatures(d)
                return (w.t("event.decision", {"action": w.label("action", d.get("action"))}),
                        w.label("role", party_role(record, g(d, "actor", "partyId"))) + "<br>" + w.v(g(d, "actor", "id")), "<br>".join(lines))
    return w.t("event.other", {"kind": w.v(kind)}), w.t("value.none"), "<br>".join(lines)


def annotations_section(w, record, translations):
    """G1/G3 (ProofTask issuer profile): the buyer's reference number and each party-provided translation with its hash
    check. A missing or mismatching translation is a limitation; it never changes the verdict on the original."""
    reference = _translations.record_buyer_reference(record)
    checks = translations if translations is not None else [dict(c, status="MISSING") for c in _translations.committed_translations(record)]
    if reference is None and not checks:
        return ""
    rows = ([w.row("annotations.buyerReference", w.v(reference))] if reference is not None else []) + [
        w.row("annotations." + c["providedBy"], w.v(c["language"]) + " " + w.v(c["sha256"]) + "<br>" + w.t("annotations." + c["status"])) for c in checks]
    return section("annotations", w.t("annotations.heading"), facts(rows) + (p(w.t("annotations.note")) if checks else ""))


def non_delivery_record_section(w, record):
    """A non-delivery record (the record member nonDelivery); facts only, never breach, fault or a decision."""
    none = record.get("nonDelivery")
    if not is_object(none):
        return ""
    return section("nonDeliveryRecord", w.t("kind.nonDeliveryRecord"), p("<b>" + w.t("nonDeliveryRecord.asOf", {"time": w.v(none.get("asOf"))}) + "</b>")
                   + facts([w.row("nonDeliveryRecord.deadline", w.v(none.get("deadline")))]) + p(w.t("nonDeliveryRecord.notice"), "notice"))


def obligations_section(w, record):
    """Each agreed milestone or period (the obligations module) with the state the record gives it."""
    obligations, states = items(g(record, "specification", "obligations")), items(record.get("obligationStates"))
    if not obligations:
        return ""
    rows = []
    for o in obligations:
        o = o if is_object(o) else {}
        s = next((x for x in states if is_object(x) and x.get("obligation") == o.get("id")), None)
        rows.append([w.v(o.get("id")), agreed_text(w, o.get("title"), record.get("specification")), w.v(g(o, "window", "dueAt")),
                     w.label("obligationState", s.get("state")) if is_object(s) else w.t("value.none")])
    return section("obligations", w.t("obligations.heading"), table(w, ["obligations.id", "obligations.title", "obligations.due", "obligations.state"], rows)
                   + (p(w.t("obligations.terminated"), "notice") if issuer_termination(record) else ""))


def device_signatures_section(w, report):
    """Acts also signed with a key on the acting person's device (the device-signature module), as the verifier reported them."""
    signed = [d for d in items((report or {}).get("deviceSignatures")) if is_object(d)]
    if not signed:
        return ""
    body = "".join(facts([w.row("kind." + str(d.get("act")), w.v(d.get("objectId"))), w.row("deviceSignature.person", w.v(d.get("actorId"))),
                          w.row("deviceSignature.key", w.v(d.get("keyFingerprint"))), w.row("deviceSignature.origin", w.v(d.get("origin"))),
                          w.row("deviceSignature.copies", w.t("deviceSignature.yes" if d.get("syncable") else "deviceSignature.no"))]) for d in signed)
    return section("deviceSignatures", w.t("kind.deviceSignatures"), body + p(w.t("deviceSignature.notice"), "notice"))


def agent_signatures_section(w, report):
    """Acts signed with an agent's own key (the agent-signature module), and whether the person-signed grant came with the file."""
    signed = [d for d in items((report or {}).get("agentSignatures")) if is_object(d)]
    if not signed:
        return ""
    body = ""
    for d in signed:
        verified = d.get("authorization") == "VERIFIED"
        body += facts([w.row("kind." + str(d.get("act")), w.v(d.get("objectId"))), w.row("agentSignature.for", w.v(d.get("actorId"))),
                       w.row("agentSignature.key", w.v(d.get("agentKeyFingerprint"))),
                       w.row("agentSignature.authorization", w.t("agentSignature.VERIFIED" if verified else "agentSignature.NOT_SUPPLIED"))]
                      + ([w.row("agentSignature.person", w.v(d.get("personKeyFingerprint"))), w.row("agentSignature.withheld", w.v(d.get("conditionsWithheld")))] if verified else []))
    return section("agentSignatures", w.t("kind.agentSignatures"), body + p(w.t("agentSignature.notice"), "notice"))


def agent_decisions_section(w, report):
    """What the parties agreed an agent may decide (the agent-decision module), and how many decisions agents made under it."""
    terms = [d for d in items((report or {}).get("agentDecisions")) if is_object(d)]
    if not terms:
        return ""
    return section("agentDecisions", w.t("kind.agentDecisions"), "".join(facts([
        w.row("agentDecision.actions", w.label("role", d.get("party")) + " \u00b7 " + " \u00b7 ".join(w.label("action", a) for a in items(d.get("actions")))),
        w.row("agentDecision.criteria", w.t("agentDecision.ANY" if d.get("criteria") == "ANY" else "agentDecision.DETERMINABLE_ONLY")),
        w.row("agentDecision.made", w.v(len(items(d.get("decisionIds")))))]) for d in terms))


def late_deliveries_section(w, record):
    """Deliveries recorded after their agreed deadline (delivery member afterDeliveryDeadline), with both times."""
    late = [d for d in items(record.get("deliveries")) if is_object(d) and is_object(d.get("afterDeliveryDeadline"))]
    if not late:
        return ""
    body = "".join(facts([w.row("kind.DELIVERY", w.v((d.get("reference") or {}).get("id"))),
                          w.row("lateDelivery.deadline", w.v(d["afterDeliveryDeadline"].get("deliveryDeadline"))),
                          w.row("lateDelivery.deliveredAt", w.v(d.get("recordedAt")))]) for d in late)
    return section("lateDeliveries", w.t("kind.lateDeliveries"), body + p(w.t("lateDelivery.notice"), "notice"))


def late_decisions_section(w, record):
    """Decisions recorded after the agreed review deadline (decision member afterReviewDeadline), with both times."""
    late = [d for d in items(record.get("decisions")) if is_object(d) and is_object(d.get("afterReviewDeadline"))]
    if not late:
        return ""
    body = "".join(facts([w.row("kind.DECISION", w.label("action", d.get("action")) + " · " + w.v((d.get("reference") or {}).get("id"))),
                          w.row("lateDecision.deadline", w.v(d["afterReviewDeadline"].get("reviewDeadline"))),
                          w.row("lateDecision.decidedAt", w.v(d.get("recordedAt")))]) for d in late)
    return section("lateDecisions", w.t("kind.lateDecisions"), body + p(w.t("lateDecision.notice"), "notice"))


def termination_notices_section(w, record):
    """Termination notices (the record member terminationNotices): party statements, never worded as an ended agreement."""
    notices = items(record.get("terminationNotices"))
    if not notices:
        return ""

    def statement(value):
        return '<span dir="auto">' + w.v(value) + "</span>" if isinstance(value, str) else w.t("terminationNotice.hidden")

    body = ""
    for n in notices:
        response = n.get("response") if is_object(n) else None
        rows = [w.row("terminationNotice.statement", statement(n.get("statement")))]
        if is_object(response):
            rows += [w.row("terminationNotice.response", statement(response.get("statement"))), w.row("terminationNotice.respondedAt", w.v(response.get("recordedAt")))]
        else:
            rows.append(w.row("terminationNotice.response", w.t("terminationNotice.noResponse")))
        body += p("<b>" + w.t("terminationNotice.given", {"party": w.label("role", n.get("by")), "time": w.v(n.get("recordedAt"))}) + "</b>") + facts(rows)
    return section("terminationNotices", w.t("kind.terminationNotices"), body + p(w.t("terminationNotice.notice"), "notice"))


def delivery_record_section(w, record):
    """A no-decision record (the record member noDecision); never worded as a result or an acceptance."""
    none = record.get("noDecision")
    if not is_object(none):
        return ""
    rows = []
    for d in items(record.get("deliveries")):
        ext = g(d, "extensions", "com.prooftask.delivery")
        files = []
        for item in items(ext.get("items") if is_object(ext) else None):
            for f in items(g(item, "files")):
                files.append(w.t("noDecisionRecord.file", {"name": w.v(g(f, "name")), "size": w.v(g(f, "size")), "digest": w.v(g(f, "sha256"))}))
        rows.append([w.v(g(d, "reference", "version")), w.v(g(d, "recordedAt")),
                     "<br>".join(files) if files else w.t("chronology.manifest", {"digest": w.v(g(d, "manifestDigest"))})])
    return section("noDecisionRecord", w.t("kind.noDecisionRecord"), p("<b>" + w.t("noDecisionRecord.asOf", {"time": w.v(none.get("asOf"))}) + "</b>")
                   + facts([w.row("noDecisionRecord.reviewDeadline", w.v(none.get("reviewDeadline"))), w.row("kind.DELIVERY", w.v(none.get("deliveryId")))])
                   + table(w, ["chronology.number", "chronology.recorderTime", "noDecisionRecord.files"], rows) + p(w.t("noDecisionRecord.notice"), "notice"))


def responsible(w, party):
    """Who resolves a known issue: a party role, or both parties."""
    return w.t("responsible.BOTH") if party == "BOTH" else w.label("role", party)


def known_issues_section(w, report):
    """Known issues recorded with MET_WITH_ISSUES verdicts (report knownIssues), as recorded commitments."""
    issues = items(g(report, "knownIssues"))
    if not issues:
        return ""
    return section("knownIssues", w.t("knownIssues.heading"), p(w.t("knownIssues.intro")) + "<ul>" + "".join(
        "<li>" + w.v(g(i, "criterionId")) + ": " + w.t("chronology.issue", {"description": w.v(g(i, "description")), "party": responsible(w, g(i, "responsibleParty")),
                                                                         "due": w.v(g(i, "dueDate"))}) + "</li>" for i in issues) + "</ul>")


def chronology_section(w, report, record):
    history = items(record.get("history"))
    rows = []
    for i, row in enumerate(history):
        label, party, details = event_details(w, record, row)
        rows.append([w.v(i + 1), label, party, w.v(g(row, "recordedAt")), details, row_time(w, report, history, i)])
    return section("chronology", w.t("chronology.heading"), p(w.t("chronology.intro")) + table(w, [
        "chronology.number", "chronology.event", "chronology.party", "chronology.recorderTime", "chronology.details", "chronology.independent"], rows))


_KNOWN_SESSIONS = {"com.prooftask.session.email-code": "EMAIL_CODE", "https://accounts.google.com": "GOOGLE",
                   "https://github.com": "GITHUB", "https://appleid.apple.com": "APPLE"}


def _known_session(value):
    """Well-known session identifiers keep their specific wording (mirrors the JavaScript statement)."""
    if not isinstance(value, dict):
        return None
    if value.get("category") == "ENTERPRISE_SSO" and "id" not in value:
        return "WORKSPACE_SSO"
    return _KNOWN_SESSIONS.get(value.get("id")) if value.get("category") in ("PASSWORDLESS", "FEDERATED_LOGIN") else None


def identity_section(w, report):
    actions = items(g(report, "actorEvidence"))
    body = p(w.t("identity.authority"))
    if not actions:
        return section("identity", w.t("identity.heading"), body + p(w.t("identity.none")))
    rows = []
    for a in actions:
        session, step, delegated = g(a, "sessionMethod"), g(a, "stepUp"), g(a, "delegatedAction")
        known = _known_session(session)
        method = [w.label("binding", g(a, "bindingMethod"))]
        if isinstance(session, dict):
            shown = w.label("session", known) if known else (w.label("sessionCategory", session.get("category"))
                                                               + (" (" + w.v(session["id"]) + ")" if isinstance(session.get("id"), str) else ""))
            method.append(w.t("identity.signIn", {"method": shown}))
        if isinstance(step, dict):
            method.append(w.t("identity.passkey") if step.get("category") == "PHISHING_RESISTANT"
                          else w.t("identity.stepUp", {"method": w.label("stepUpCategory", step.get("category"))}))
        if isinstance(delegated, dict):
            method.append(w.t("identity.delegated", {"action": w.v(delegated.get("id"))}))
        binding = text_of(g(a, "bindingMethod"))
        if known:
            key = "notProve.session." + known
        elif isinstance(session, dict):
            key = "notProve.session.category"
        elif "notProve.binding." + binding in TEXT["en"]:
            key = "notProve.binding." + binding
        else:
            key = "notProve.binding.UNSPECIFIED"
        limits = [w.t(key)]
        if isinstance(step, dict) and step.get("category") == "PHISHING_RESISTANT":
            limits.append(w.t("notProve.passkey"))
        rows.append([w.label("kind", g(a, "kind")) + "<br>" + w.v(g(a, "objectId")) + "<br>" + w.v(g(a, "recordedAt")) + ' <span class="note">' + w.t("time.recorderDeclared") + "</span>",
                     w.v(g(a, "actorId")), w.v(g(a, "declaredBy")), "<br>".join(method), " ".join(limits)])
    body += table(w, ["identity.action", "identity.account", "identity.declaredBy", "identity.method", "identity.notProve"], rows)
    return section("identity", w.t("identity.heading"), body)


def time_section(w, report):
    a = g(report, "anchors")
    body = p(w.t("times.meaning"))
    if not is_object(a):
        return section("times", w.t("times.heading"), body + p(w.t("times.none")))
    if items(a.get("recordTimes")):
        tokens = items(a.get("recordTimes"))
    elif g(a, "time", "status") and g(a, "time", "status") != "NOT_PRESENT":
        tokens = [a["time"]]
    else:
        tokens = []
    body += table(w, ["times.status", "times.genTime", "times.latest", "times.tsa", "times.assurance", "times.revocation"], [[
        w.label("tokenStatus", g(t, "status")), w.v(first(g(t, "genTime"), "")), w.v(first(g(t, "latestTime"), "")), w.v(first(g(t, "tsa"), "")),
        w.label("assurance", first(g(t, "assurance"), "")), w.label("revocation", first(g(t, "revocation"), ""))] for t in tokens]) if tokens else p(w.t("times.noRecordToken"))
    b = a.get("bitcoin")
    body += facts([w.row("times.bitcoin", w.t("times.bitcoinVerified", {"height": w.v(b.get("height")), "time": w.v(b.get("blockTime"))})
                         if g(b, "status") == "VERIFIED" else w.label("bitcoin", first(g(b, "status"), "NOT_PRESENT"))),
                   w.row("times.earliest", w.v(a["earliestIndependentTime"]) if isinstance(a.get("earliestIndependentTime"), str) else w.t("times.notEstablished"))])
    return section("times", w.t("times.heading"), body)


def proofs_section(w, report):
    rows = ["signature", "chain", "fingerprints", "timestamps"]
    bitcoin = g(report, "anchors", "bitcoin", "status")
    if bitcoin and bitcoin != "NOT_PRESENT":
        rows.append("bitcoin")
    if items(g(report, "credentials")):
        rows.append("trustList")
    if any(is_object(g(c, "issuer")) for c in items(g(report, "credentials"))):
        rows.append("authority")
    if items(g(report, "regions")):
        rows.append("regions")
    return section("proofs", w.t("proofs.heading"), table(w, ["proofs.proof", "proofs.shows", "proofs.notShows"],
                                                         [[w.t("proof." + r + ".name"), w.t("proof." + r + ".shows"), w.t("proof." + r + ".not")] for r in rows]))


def verify_section(w, inp):
    steps = [w.t("verify.obtain"), w.t("verify.tools", {"browser": w.v(PUBLIC_ORIGIN + "/audit/buyer-confirmed"), "cli": w.v(PUBLIC_ORIGIN + "/developers/verify-conformity.mjs"),
                                                        "python": w.v("python -m prooftask.conformity")}),
             w.t("verify.keys", {"bundle": w.v(PUBLIC_ORIGIN + "/.well-known/prooftask-trust-bundle.json"), "repository": w.v(SDK_REPOSITORY)}),
             w.t("verify.run", {"node": w.v("node verify-conformity.mjs RECORD_FILE TRUST_FILE --statement=" + w.locale),
                                "python": w.v("python -m prooftask.conformity --statement " + w.locale + " RECORD_FILE TRUST_FILE")}),
             w.t("verify.expect", {"result": w.label("status", g(inp["report"], "status")), "fingerprint": w.v(first(inp["recordFingerprint"], ""))})]
    return section("verify", w.t("verify.heading"), "<ol>" + "".join("<li>" + s + "</li>" for s in steps) + "</ol>")


def limits_section(w, report):
    listed = "".join("<li>" + w.t("limits." + k) + "</li>" for k in ("payment", "quality", "authority", "identity", "times", "copies", "opinion"))
    reasons = "".join("<li>" + w.v(r) + "</li>" for r in items(g(report, "reasons")))
    return section("limits", w.t("limits.heading"), "<ul>" + listed + "</ul>" + (p(w.t("limits.reasons")) + '<ul class="codes">' + reasons + "</ul>" if reasons else ""))


def render_evidence_statement(report, record, record_fingerprint, checked_at, locale, translations=None):
    """The complete document for a report and the record it was verified from. Deterministic; no script, no external resource."""
    w = Writer(locale)
    report = first(report, {})
    record = None if text_of(report.get("status")) == "INVALID" else record
    inp = {"report": report, "record": record, "recordFingerprint": record_fingerprint, "checkedAt": checked_at}
    main = header(w, inp)
    if record:
        main += (about(w, record) + agreement_section(w, report, record) + annotations_section(w, record, translations) + obligations_section(w, record) + delivery_record_section(w, record) + non_delivery_record_section(w, record) + late_deliveries_section(w, record) + late_decisions_section(w, record) + termination_notices_section(w, record) + party_signing_section(w, report, record) + device_signatures_section(w, report) + agent_decisions_section(w, report) + agent_signatures_section(w, report)
                 + regions_section(w, report, record) + chronology_section(w, report, record) + known_issues_section(w, report) + identity_section(w, report) + time_section(w, report) + proofs_section(w, report)
                 + verify_section(w, inp) + limits_section(w, report))
    main += "<footer>" + p(w.t("footer.generated", {"schema": w.v(STATEMENT_SCHEMA)})) + "</footer>"
    title = w.t("title") + (" · " + FSI + esc(text_of(g(record, "identity", "resultId"))) + PDI if record else "")
    return ('<!doctype html>\n<html lang="' + w.locale + '" dir="' + ("rtl" if w.locale == "ar" else "ltr") + '">\n<head><meta charset="utf-8">'
            + '<meta name="viewport" content="width=device-width,initial-scale=1">'
            + "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
            + '<meta name="generator" content="' + STATEMENT_SCHEMA + '"><title>' + title + "</title><style>" + CSS + "</style></head>\n<body><main>\n" + main
            + "</main></body>\n</html>\n")


def _invalid(code):
    return {"schema": "https://humanjudgment.org/ns/conformity-verification/1.0", "status": "INVALID", "closure": "NOT_ESTABLISHED",
            "disclosures": {"disclosed": 0, "total": 0}, "reasons": [code]}


def _resolved(artifact, trust):
    # S15: the keys after the key-history log the policy carries, as the verifier used them.
    trust = _issuer_history.apply(trust, _fail, canonical_time, b64url_decode)[0]
    if isinstance(artifact, str):
        presentation, full = artifact, False
    elif is_object(artifact) and "payload" in artifact and "signatures" in artifact:
        # S11: a partial presentation in the SD-JWT JSON serialization, in its canonical form.
        presentation, full = canonical_bytes(artifact).decode("utf-8"), False
    elif is_object(artifact) and artifact.get("schema") == PACKAGE:
        # Either serialization (S11: a dual-signed record is record.sd-jwt.json).
        entry = next((f for f in items(artifact.get("files")) if g(f, "path") in ("record.sd-jwt", "record.sd-jwt.json")), None)
        if entry is None:
            return None, None
        presentation, full = decode_utf8(b64url_decode(entry["data"])), True
    else:
        return None, None
    record = verify_record_jwt(presentation, KeyPolicy(trust, weigh_revoked=True), full, {PRIVATE_CONTENT})[0]
    return record, "sha256:" + hashlib.sha256(parse_presentation(presentation)[0].encode("ascii")).hexdigest()


def evidence_statement(artifact_bytes, trust, *, checked_at, locale="en", anchor_trust=None):
    """Verify a record (a Conformity Package, a compact partial presentation, or a ProofTask result record file carrying a
    Package) against the issuer keys `trust` (a Conformity issuer policy, or a ProofTask trust bundle with a `conformity`
    member) and return `(status, html)`. An INVALID file yields a statement that shows none of its content."""
    if not isinstance(trust, dict):
        raise ValueError("RESULT_TRUST_REQUIRED")
    policy = trust if "issuers" in trust else trust.get("conformity")
    record, fingerprint, translations = None, None, None
    try:
        text = decode_utf8(bytes(artifact_bytes))
        artifact = parse_text(text, 17 * 1024 * 1024) if text.lstrip().startswith("{") else text.strip()
        if is_object(artifact) and artifact.get("schema") in WRAPPERS:
            artifact = artifact.get("record")
        report = verify_artifact(artifact, policy, checked_at=checked_at, handlers={PRIVATE_CONTENT}, anchor_trust=anchor_trust)
        if report.get("status") != "INVALID":
            record, fingerprint = _resolved(artifact, policy)
            if record is not None:
                # G3: the translations the record commits, checked against the files of the same Package (none for a presentation).
                translations = _translations.translation_checks(record, artifact.get("files") if is_object(artifact) and artifact.get("schema") == PACKAGE else None)
    except (Fail, InputError) as error:
        report, record = _invalid(error.code if error.code in REASONS else "INVALID_CONFORMITY_INPUT"), None
    except (KeyError, TypeError, AttributeError, IndexError, ValueError):
        report, record = _invalid("INVALID_CONFORMITY_INPUT"), None
    return report["status"], render_evidence_statement(report, record, fingerprint, checked_at, locale, translations)
