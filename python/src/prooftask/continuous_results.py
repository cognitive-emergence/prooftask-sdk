"""Continuous results: send one party's records of a continuous cooperation, read its batches and signed results, and
check a signed result offline (https://prooftask.com/developers/continuous-results.md).

These three endpoints are not Agent API operations. They take a record key (``ptx_…``) that a signed-in person of one
party creates on the cooperation page, so they have their own small client and never receive an Agent credential.
Hand-written from https://prooftask.com/developers/continuous-results-openapi.json. Standard library only."""
import base64
import binascii
import hashlib
import json
import re
import urllib.request
from typing import Any, Dict, List, Literal, Optional, Sequence, TypedDict, Union

from .client import SDK_VERSION, _NoRedirect, _checked_origin, _exchange

#: Why one record of an accepted request was refused (``errors[].reason``). The other records of the request are kept.
RECORD_ERROR_REASONS = (
    "EXECUTION_RECORD_INVALID", "EXECUTION_RECORD_ID_INVALID", "EXECUTION_RECORD_TIME_INVALID", "EXECUTION_RECORD_REOPENED_INVALID",
    "EXECUTION_RECORD_HANDOFF_INVALID", "EXECUTION_RECORD_FACT_INVALID", "EXECUTION_RECORD_KIND_INVALID", "EXECUTION_RECORD_QUANTITY_INVALID",
    "EXECUTION_RECORD_VALUE_CHANGED", "EXECUTION_RECORD_UPDATED_INVALID", "EXECUTION_RECORD_TIME_REQUIRED", "EXECUTION_RECORD_IN_FUTURE",
    "EXECUTION_RECORD_OUTSIDE_TERM", "EXECUTION_RECORD_AFTER_FINAL", "EXECUTION_RECORD_TIME_CHANGED", "EXECUTION_BATCH_FULL")
RecordErrorReason = Literal[
    "EXECUTION_RECORD_INVALID", "EXECUTION_RECORD_ID_INVALID", "EXECUTION_RECORD_TIME_INVALID", "EXECUTION_RECORD_REOPENED_INVALID",
    "EXECUTION_RECORD_HANDOFF_INVALID", "EXECUTION_RECORD_FACT_INVALID", "EXECUTION_RECORD_KIND_INVALID", "EXECUTION_RECORD_QUANTITY_INVALID",
    "EXECUTION_RECORD_VALUE_CHANGED", "EXECUTION_RECORD_UPDATED_INVALID", "EXECUTION_RECORD_TIME_REQUIRED", "EXECUTION_RECORD_IN_FUTURE",
    "EXECUTION_RECORD_OUTSIDE_TERM", "EXECUTION_RECORD_AFTER_FINAL", "EXECUTION_RECORD_TIME_CHANGED", "EXECUTION_BATCH_FULL"]
BATCH_STATES = ("COLLECTING", "OBSERVING", "WAITING_DATA", "PAUSED", "EMPTY", "TO_CONFIRM", "CONFIRMED_OPEN", "CONFIRMED")
#: What a batch waits for. PROVIDER is the supplier.
BATCH_HOLDS = ("WAITING_BUYER_DATA", "WAITING_PROVIDER_DATA", "WAITING_BOTH_DATA", "NOT_ENABLED", "CAP_REACHED", "QUOTE_REQUIRED",
               "UNAVAILABLE", "NO_AUTHORIZATION", "OVER_LIMIT")
RESULT_TYPE = "prooftask-outcome-batch+jwt"
#: The JWS type of a separate signed confirmation (rules of version 2).
CONFIRMATION_TYPE = "prooftask-outcome-batch-confirmation+jwt"

#: A time: a timestamp with a time zone ("2026-10-01T10:00:00Z"), or Unix seconds or milliseconds.
RecordTime = Union[str, int, float]


class _RecordErrorRequired(TypedDict):
    index: int
    reason: RecordErrorReason


class RecordError(_RecordErrorRequired, total=False):
    """One refused record. ``index`` is its position in the request, from 0; ``item`` is present when the record could be read."""
    item: str


class SendRecordsResult(TypedDict):
    """The answer to an accepted request. Read ``rejected`` and ``errors``: some records may have been refused."""
    accepted: int
    unchanged: int
    rejected: int
    errors: List[RecordError]


class BatchCounts(TypedDict):
    eligible: int
    excluded: int
    pending: int
    review: int
    buyerOnly: int


class _BatchRequired(TypedDict):
    id: str
    start: str
    end: str
    state: str
    hold: Optional[str]
    judged: bool
    counts: BatchCounts
    amount: str
    windowClosesAt: str
    judgedFrom: str
    version: int
    confirmed: Optional[Dict[str, Any]]


class Batch(_BatchRequired, total=False):
    """One batch. ``version`` is the latest signed version (0 when none); ``hold`` is what it waits for, or None;
    ``amount`` follows from the agreed prices and is not a payment.

    Under rules of version 2 the count is signed when the batch is due, before anyone confirms it. ``counted`` is then
    the latest signed count, confirmed or not (None when none), and ``confirmed`` is that count only once its separate
    confirmation is signed. A count in ``counted`` does not mean the buyer agreed: read ``confirmed``.
    ``notReceived`` names the parties whose records were not complete when the batch was counted."""
    counted: Optional[Dict[str, Any]]
    notReceived: List[str]


class BatchList(TypedDict):
    """Up to 60 batches, newest first. ``side`` is the party this key belongs to (PROVIDER is the supplier)."""
    taskId: str
    side: str
    now: str
    batches: List[Batch]


class _ResultFileStatusRequired(TypedDict):
    signed: Literal[False]
    asOf: str
    latestVersion: int
    isLatest: bool
    openItems: int


class ResultFileStatus(_ResultFileStatusRequired, total=False):
    """What the service knew about the batch when it wrote the file. Not signed and not part of the result; true only at ``asOf``.

    ``confirmed`` is present under rules of version 2 only: whether a signed confirmation of this version existed at
    ``asOf``. It is not signed: check the ``confirmation`` member itself with ``verify_confirmation``."""
    confirmed: bool


class _ResultConfirmationRequired(TypedDict):
    """Rules of version 2: the buyer's confirmation of one signed count, or the prior authorization that applied.

    ``statement`` has the schema "prooftask.outcome-batch-confirmation/v1", or "…/v2" when an agent of the buyer confirmed
    (rules of version 2); its ``count`` is the SHA-256 of the signature
    text of the count it confirms. ``signature`` is a compact JWS over the canonical JSON of ``statement``."""
    statement: Dict[str, Any]
    signature: str


class ResultConfirmation(_ResultConfirmationRequired, total=False):
    """A signed confirmation. ``agentGrant`` is present when an agent with its own key confirmed: the permission a
    person's device signed for that key."""
    agentGrant: Dict[str, Any]


class ResultFile(TypedDict):
    """The signed result file of one batch: the readable values, the item list as CSV, the signature over both,
    and ``status``, which is not signed (``verify_result`` checks the file without it).

    ``result["schema"]`` is "prooftask.outcome-batch/v1" under rules of version 1. Under rules of version 2 it is
    "prooftask.outcome-batch/v2" or "/v3": the signed count alone, with ``countedAt`` and no ``confirmation`` member inside it, and
    with ``lines``, ``fixedFee``, ``minimum``, ``maximum``, ``days`` and ``notReceived`` in place of ``unitPrice``. Version 3 also states
    ``issuer``, ``parties``, ``purpose``, ``agreementVersion``, ``questionsUntil``,
    ``recordsUntil`` and ``correction``.
    The file then also carries ``confirmation`` once that count is confirmed (see ``CountFile``).

    The file can carry ``timestamps`` as well (see ``CountFile``)."""
    result: Dict[str, Any]
    items: str
    signature: str
    status: ResultFileStatus


class CountFile(ResultFile, total=False):
    """The result file under rules of version 2: the same four members, and ``confirmation`` only once the count is
    confirmed. A file without it is a valid signed count that nobody has confirmed; it never means the buyer agreed.

    ``timestamps`` is present once an authority has stamped a signature of the file: ``items`` with ``of`` ("COUNT" or
    "CONFIRMATION"), ``sha256`` of the stamped signature text and the RFC 3161 ``token`` (DER in base64), and
    ``validationPem``, the certificates and revocation lists. It is not signed, and the checks here do not read it."""
    confirmation: ResultConfirmation
    timestamps: Dict[str, Any]


_KEY = re.compile(r"^ptx_[A-Za-z0-9_-]{43}$")
_BATCH = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_INTAKE = "/api/acceptance/executions/intake"


class ContinuousResultsClient:
    """Sends records and reads batches with a record key (``ptx_…``), shown once when a person creates it.

    The key reads batches and results only when that person allowed reading. ``max_retries`` retries network failures,
    timeouts, 429 and 503; a 429 waits for the seconds in ``retry-after`` first."""

    def __init__(self, key: str, origin: str = "https://prooftask.com", timeout: float = 30.0, max_retries: int = 2,
                 user_agent: Optional[str] = None) -> None:
        if not isinstance(key, str) or not _KEY.match(key):
            raise ValueError("key must be a record key: ptx_ followed by 43 characters")
        self.origin = _checked_origin(origin)
        self._key = key
        self._timeout = timeout
        self._max_retries = max_retries
        self._user_agent = "prooftask-sdk-python/%s%s" % (SDK_VERSION, " " + user_agent if user_agent else "")
        self._opener = urllib.request.build_opener(_NoRedirect)

    def _call(self, operation: str, method: str, path: str, body: Any, options: Optional[Dict[str, Any]]) -> Any:
        options = options or {}
        payload = None if body is None else json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {"accept": "application/json", "user-agent": self._user_agent, "authorization": "Bearer " + self._key}
        if payload is not None:
            headers["content-type"] = "application/json"
        return _exchange(self._opener, operation, method, self.origin + path, headers, payload, method != "GET",
                         options.get("max_retries", self._max_retries), options.get("timeout", self._timeout))

    def send_records(self, records: Sequence[Any], complete_through: Optional[RecordTime] = None,
                     options: Optional[Dict[str, Any]] = None) -> SendRecordsResult:
        """Send this party's records, at most 2,000 in one request.

        A refused record does not refuse the others: the answer lists it under ``errors``. Sending the same record
        again changes nothing and is not charged again, so this call is retried, and after an uncertain result you send
        the same records again. ``complete_through`` states that you have sent every record up to that time; with an
        empty list you state it without sending anything new."""
        if isinstance(records, (str, bytes, dict)) or not isinstance(records, (list, tuple)):
            raise TypeError("send_records: records must be a list")
        body: Dict[str, Any] = {"records": list(records)}
        if complete_through is not None:
            body["completeThrough"] = complete_through
        return self._call("send_records", "POST", _INTAKE, body, options)

    def list_batches(self, options: Optional[Dict[str, Any]] = None) -> BatchList:
        """List up to 60 batches of this key's cooperation, newest first. Needs a key that may read."""
        return self._call("list_batches", "GET", _INTAKE + "/batches", None, options)

    def get_result(self, batch: str, version: Optional[int] = None, options: Optional[Dict[str, Any]] = None) -> ResultFile:
        """Read the signed result file of one batch (``batch`` is its id, for example "2026-10-01"). Needs a key that may read.

        ``version`` reads an earlier version. A batch without a signed result answers 404 ``EXECUTION_NOT_FOUND``:
        request a result only when the batch's ``version`` is 1 or more."""
        if not isinstance(batch, str) or not _BATCH.match(batch):
            raise ValueError("get_result: batch is the batch id, for example 2026-10-01")
        if version is not None and (isinstance(version, bool) or not isinstance(version, int) or not 1 <= version <= 999999):
            raise ValueError("get_result: version is a whole number from 1")
        return self._call("get_result", "GET", "%s/batches/%s/result%s" % (_INTAKE, batch, "" if version is None else "?version=%d" % version), None, options)


def _base64url(text: str) -> bytes:
    if not re.match(r"^[A-Za-z0-9_-]*$", text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def verify_result(file: Any, public_key_pem: str) -> bool:
    """Check a signed result file offline against a published key. No network.

    Checks the signature, that the readable values are exactly the signed ones, and that the item list is the one the
    result names (``itemsSha256``). ``public_key_pem`` is the Ed25519 key from
    https://prooftask.com/.well-known/prooftask-trust-bundle.json (``keys[].publicKeyPem``); keep a copy you obtained
    yourself. True shows the file is what ProofTask signed; it states a count, never a payment. Under rules of version 2
    (``result["schema"]`` ends in "/v2" or "/v3") the count is signed before anyone confirms it: True does not
    mean the buyer agreed. Use ``verify_confirmation`` for that."""
    from .conformity import _ed25519, _json
    try:
        result, items, signature = file["result"], file["items"], file["signature"]
        if not isinstance(result, dict) or not isinstance(items, str) or not isinstance(signature, str) or not isinstance(public_key_pem, str):
            return False
        parts = signature.split(".")
        if len(parts) != 3:
            return False
        header, payload, value = parts
        head = json.loads(_base64url(header).decode("utf-8"))
        key = _ed25519.public_key_from_pem(public_key_pem)
        return (isinstance(head, dict) and head.get("alg") == "EdDSA" and head.get("typ") == RESULT_TYPE and key is not None
                and _base64url(payload).decode("utf-8") == _json.canonical(result)
                and hashlib.sha256(items.encode("utf-8")).hexdigest() == result.get("itemsSha256")
                and _ed25519.verify(key, (header + "." + payload).encode("ascii"), _base64url(value)))
    except (KeyError, TypeError, ValueError, binascii.Error):
        return False


def verify_confirmation(file: Any, public_key_pem: str) -> bool:
    """Check the ``confirmation`` member of a result file offline (rules of version 2). No network.

    Checks its own signature, that the readable statement is exactly the signed one, and that it names the signed count
    in the same file: ``count`` is the SHA-256 of the file's ``signature``, with the same project, batch, version, amount
    and currency. The key is the one ``verify_result`` takes. False when the file has no ``confirmation``: that is a valid
    count nobody has confirmed, not an error, and nothing in it speaks for the buyer. Run ``verify_result`` on the same
    file as well: this function does not check the count's own signature. When an agent confirmed
    (``confirmation["method"]`` is "AGENT"), the agent's own signature is checked too; ``agentGrant`` is not."""
    from .conformity import _ed25519, _json
    try:
        result, signature, confirmation = file["result"], file["signature"], file.get("confirmation")
        if confirmation is None:
            return False
        said, signed = confirmation["statement"], confirmation["signature"]
        if (not isinstance(result, dict) or not isinstance(signature, str) or not isinstance(said, dict) or not isinstance(signed, str)
                or not isinstance(public_key_pem, str)):
            return False
        parts = signed.split(".")
        if len(parts) != 3:
            return False
        header, payload, value = parts
        head = json.loads(_base64url(header).decode("utf-8"))
        key = _ed25519.public_key_from_pem(public_key_pem)
        same = all(name in said and _same(said[name], result.get(name)) for name in ("taskId", "version", "amount", "currency"))
        return (isinstance(head, dict) and head.get("alg") == "EdDSA" and head.get("typ") == CONFIRMATION_TYPE and key is not None
                and _base64url(payload).decode("utf-8") == _json.canonical(said)
                and _well_named(said, result) and result.get("schema") in ("prooftask.outcome-batch/v2", "prooftask.outcome-batch/v3")
                and said.get("count") == hashlib.sha256(signature.encode("utf-8")).hexdigest()
                and same and isinstance(said.get("batch"), dict) and isinstance(result.get("batch"), dict)
                and "id" in said["batch"] and _same(said["batch"]["id"], result["batch"].get("id"))
                and _ed25519.verify(key, (header + "." + payload).encode("ascii"), _base64url(value)))
    except (AttributeError, KeyError, TypeError, ValueError, binascii.Error):
        return False


def _well_named(said: Dict[str, Any], count: Dict[str, Any]) -> bool:
    """Version 1 never names an agent, version 2 always does, and version 3 names the buyer of the count it confirms."""
    how, named = said["confirmation"], count.get("schema") == "prooftask.outcome-batch/v3"
    if named != (said.get("schema") == "prooftask.outcome-batch-confirmation/v3"):
        return False
    if named:
        by = said["by"]
        if said["issuer"] != count["issuer"] or by["role"] != "BUYER" or by["organization"] != count["parties"]["buyer"]:
            return False
        return _agent_signed(said) if how["method"] == "AGENT" else "agentSignature" not in said
    if said.get("schema") == "prooftask.outcome-batch-confirmation/v1":
        return how["method"] != "AGENT"
    return said.get("schema") == "prooftask.outcome-batch-confirmation/v2" and how["method"] == "AGENT" and _agent_signed(said)


def _agent_signed(said: Dict[str, Any]) -> bool:
    """The agent's own signature, when present, must fit exactly this act."""
    from .conformity import _agent_signature
    how = said["confirmation"]
    if "agentSignature" not in said:
        return True
    own = said["agentSignature"]
    act = {name: said[name] for name in ("issuer", "taskId", "agreementDigest", "batch", "version", "count", "amount", "currency")}
    act.update(schema="prooftask.outcome-batch-act/v1", act="CONFIRM_COUNT", agent=how["agent"]["id"], grant=own["grant"])
    try:
        _agent_signature.verify(own, act)
        return True
    except _agent_signature.AgentSignatureError:
        return False


def _same(a: Any, b: Any) -> bool:
    # The comparison of the reference check: equal values of the same type, so True never equals 1.
    return type(a) is type(b) and a == b
