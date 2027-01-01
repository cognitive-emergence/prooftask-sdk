"""Precise offline citations using the same local verifier as the TypeScript SDK."""
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Union

from .errors import ProofTaskError

_Input = Union[bytes, str, Dict[str, Any]]


def _encode(value: _Input) -> bytes:
    if isinstance(value, bytes):
        return value
    return (value if isinstance(value, str) else json.dumps(value, allow_nan=False)).encode("utf-8")


def verify_result_reference(
    record: _Input, trust: _Input, *, verifier_path: Union[str, os.PathLike],
    address: Optional[str] = None, expected_reference: Optional[Dict[str, Any]] = None,
    checked_at: Optional[str] = None, status: Optional[_Input] = None,
    predecessors: Sequence[_Input] = (), timeout: float = 60,
) -> Dict[str, Any]:
    """Resolve an address or verify a saved citation. Inputs are local JSON bytes, text or objects.

    Pass an independently trusted ProofTask trust bundle and a trusted verify-conformity.mjs
    executable file. This optional helper uses Node.js 24 on PATH. No download or API call occurs.
    Leave packageDigest out of expected_reference to check the record itself: it names the exact file bytes, which change
    when evidence such as an independent timestamp is added beside the unchanged signed record. After a mismatch, differs
    names the members that do not match.
    Read selection separately from outcome and currentStatus. A match grants no payment authority.
    """
    if trust is None or (address is None) == (expected_reference is None):
        raise ValueError("Supply a trust bundle and exactly one of address or expected_reference")
    if address is not None and (not isinstance(address, str) or not 0 < len(address) <= 2048):
        raise ValueError("Invalid result address")
    if checked_at is not None and not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", checked_at):
        raise ValueError("checked_at must be a canonical UTC timestamp with milliseconds")
    if isinstance(predecessors, (bytes, str)) or len(predecessors) > 20:
        raise ValueError("Supply at most 20 predecessor files")
    verifier = Path(verifier_path).resolve()
    node = shutil.which("node")
    if not node or not verifier.is_file():
        raise ProofTaskError("Precise references require Node.js 24 and a local verify-conformity.mjs file")
    with tempfile.TemporaryDirectory(prefix="prooftask-verify-") as temporary:
        directory = Path(temporary).resolve()

        def save(name: str, value: _Input) -> str:
            path = directory / name
            with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
                stream.write(_encode(value))
            return str(path)

        args = [os.path.abspath(node), "--permission", "--allow-fs-read=" + str(directory),
                "--allow-fs-read=" + str(verifier), str(verifier), save("record.json", record), save("trust.json", trust)]
        if expected_reference is not None:
            args.append("--expect-reference=" + save("citation.json", expected_reference))
        else:
            args.append("--address=" + str(address))
        if checked_at is not None:
            args.append("--at=" + checked_at)
        if status is not None:
            args.append("--status=" + save("status.json", status))
        total = 0
        for index, value in enumerate(predecessors):
            data = _encode(value)
            total += len(data)
            if len(data) > 17 * 1024 * 1024 or total > 64 * 1024 * 1024:
                raise ValueError("Predecessor size limit exceeded")
            args.append("--predecessor=" + save("prior-%d.json" % index, data))
        try:
            run = subprocess.run(args, cwd=directory, env={}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            raise ProofTaskError("The offline verifier could not run") from None
    if run.returncode not in (0, 1, 3, 4):
        raise ProofTaskError("The offline verifier could not run (exit %d)" % run.returncode)
    try:
        report = json.loads(run.stdout)
    except ValueError:
        raise ProofTaskError("The offline verifier returned no JSON report") from None
    # Older verifiers may return a record verdict without resolving the requested object.
    expected = "MATCH" if expected_reference is not None else "RESOLVED"
    if (not isinstance(report, dict) or report.get("historicalOnly") is not True
            or report.get("paymentAuthorization") != "NOT_ESTABLISHED" or report.get("projectAcceptance") != "NOT_ESTABLISHED"
            or (run.returncode == 0 and (report.get("selection") != expected or report.get("outcome") != "VERIFIED_WITH_LIMITATIONS"
                                         or not report.get("citation") or not report.get("fact")))
            or (run.returncode != 0 and (report.get("selection") not in ("UNAVAILABLE", "MISMATCH")
                                         or not report.get("error") or report.get("citation") or report.get("fact")))):
        raise ProofTaskError("Expected a result reference report from verify-conformity.mjs")
    return report
