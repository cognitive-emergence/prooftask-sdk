"""python -m prooftask.conformity [--sessions | --result-file] ARTIFACT TRUST [OPTIONS.json] [--openings FILE]
python -m prooftask.conformity --statement LOCALE ARTIFACT TRUST [OPTIONS.json]

Prints the verification report as JSON. Exit status: 0 verified or partial disclosure (read the reasons),
1 INVALID, 3 INDETERMINATE, 2 usage error.
Use --sessions on a downloaded result record or full native Package for its private issuer-observed session timeline.
Use --result-file to also verify public registration and optional private field openings. A separate --openings file overrides embedded openings.
OPTIONS.json may supply independent "anchorTrust" for a Package, and the issuer's "statusLog" or a "statusList" (Token Status
List JWT) to report whether the record is still current, and "referenced" (a list of referenced records: Packages or
presentations) to report each typed reference of the record. Supply "checkedAt" to check freshness. Partitioned records
require a matching signed checkpoint and "checkedAt" to establish current standing. A Status statement requires
"checkedAt" (canonical UTC) and "expectedStatus" {issuer, resultId, headDigest}. This is the verifier command contract of conformance/conformity-1.
--statement prints the evidence statement (printable HTML) of a result record in LOCALE (en, zh-CN, ja, ko, ar, es, pt-BR);
it is the same text the browser and command-line verifiers produce. OPTIONS.json may give "checkedAt" (default now).
"""
import json
import sys

from ._json import InputError, parse_bytes
from .verifier import inspect_record_sessions, inspect_result_file, verify_artifact

LIMIT = 17 * 1024 * 1024


def _read(path, limit):
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input too large: " + path)
    return data


def statement(argv):
    from datetime import datetime, timezone
    from ._statement import STATEMENT_LOCALES, evidence_statement
    if len(argv) not in (3, 4) or argv[0] not in STATEMENT_LOCALES or any(a.startswith("-") for a in argv):
        sys.stderr.write(__doc__)
        return 2
    try:
        artifact, trust = _read(argv[1], LIMIT), parse_bytes(_read(argv[2], 1024 * 1024), 1024 * 1024)
        options = parse_bytes(_read(argv[3], 256 * 1024)) if len(argv) == 4 else {}
    except (OSError, ValueError, InputError) as error:
        sys.stderr.write("Cannot read input: %s\n" % error)
        return 2
    if not isinstance(options, dict) or not isinstance(trust, dict):
        sys.stderr.write("OPTIONS and TRUST must be JSON objects\n")
        return 2
    now = datetime.now(timezone.utc)
    checked_at = options.get("checkedAt") or now.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (now.microsecond // 1000)
    status, html = evidence_statement(artifact, trust, checked_at=checked_at, locale=argv[0], anchor_trust=options.get("anchorTrust"))
    sys.stdout.buffer.write(html.encode("utf-8"))
    return {"INVALID": 1, "INDETERMINATE": 3}.get(status, 0)


def main(argv):
    if argv == ["--version"]:
        from ._modules import VERIFIER_ID, VERIFIER_RULES
        print(VERIFIER_ID + " rules " + VERIFIER_RULES)
        return 0
    if argv and argv[0] == "--statement":
        return statement(argv[1:])
    readers = {"--sessions": inspect_record_sessions, "--result-file": inspect_result_file}
    reader = readers.get(argv[0]) if argv else None
    if reader:
        argv = argv[1:]
    openings_path = None
    if reader is inspect_result_file and len(argv) >= 4 and argv[-2] == "--openings":
        openings_path, argv = argv[-1], argv[:-2]
    if len(argv) not in (2, 3) or any(a.startswith("-") for a in argv):
        sys.stderr.write(__doc__)
        return 2
    try:
        openings = _read(openings_path, 8 * 1024 * 1024) if openings_path is not None else None
        artifact, trust = _read(argv[0], LIMIT), parse_bytes(_read(argv[1], 1024 * 1024), 1024 * 1024)
        options = parse_bytes(_read(argv[2], 256 * 1024)) if len(argv) == 3 else {}
    except (OSError, ValueError, InputError) as error:
        sys.stderr.write("Cannot read input: %s\n" % error)
        return 2
    if not isinstance(options, dict):
        sys.stderr.write("OPTIONS must be a JSON object\n")
        return 2
    if reader:
        try:
            extra = {"openings_bytes": openings} if openings is not None else {}
            details = reader(artifact, trust, anchor_trust=options.get("anchorTrust"), **extra)
        except ValueError as error:
            sys.stderr.write("Cannot inspect the signed delivery record: %s\n" % error)
            return 1
        sys.stdout.write(json.dumps(details, indent=2, ensure_ascii=False) + "\n")
        private = details.get("privateContent", {})
        if private.get("reason") or private.get("mismatched"):
            return 1
        registration = details.get("registration", {})
        if registration.get("status") == "FAILED" or registration.get("treeHeadTime", {}).get("status") == "FAILED":
            return 1
        if details.get("registrationExpected") and registration.get("status") in {"PENDING", "NOT_PRESENT"}:
            return 3
        return 0
    report = verify_artifact(artifact, trust, checked_at=options.get("checkedAt"), expected_status=options.get("expectedStatus"),
                             anchor_trust=options.get("anchorTrust"), status_log=options.get("statusLog"), status_list=options.get("statusList"),
                             referenced=options.get("referenced"))
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return {"INVALID": 1, "INDETERMINATE": 3}.get(report["status"], 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
