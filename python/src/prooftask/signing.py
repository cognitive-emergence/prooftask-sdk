"""Signing with the agent's own key. When a grant names the agent's key, an act that enters the record needs its signature:
ProofTask first answers with the statement it would record, and the same request is sent again with a signature over it. The
client does both steps and never signs a statement that says something else than the request.

The standard library has no Ed25519, so ``sign`` is a function of yours: it takes the exact bytes and returns the 64-byte
signature, for example ``Ed25519PrivateKey.sign`` of the ``cryptography`` package or a call to your key service."""
import base64
import hashlib
import json
from typing import Any, Callable, Dict, Optional

from .errors import ProofTaskError

Sign = Callable[[bytes], bytes]
#: Your own check before signing: ``review(statement, request)``. Raise to refuse.
Review = Callable[[Dict[str, Any], Any], None]
_ACT_STATEMENT = "https://humanjudgment.org/ns/conformity-act-statement/1.0"
_BATCH_ACT = "prooftask.outcome-batch-act/v1"


class StatementMismatchError(ProofTaskError):
    """The statement does not say what the request says. Nothing was signed and nothing was recorded."""

    def __init__(self, member: str) -> None:
        self.member = member
        super().__init__("The statement to sign does not match the request: " + member)


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def check_agent_statement(asked: Any, body: Any, project_id: Optional[str] = None) -> None:
    """Raise ``StatementMismatchError`` unless the statement is well formed and says the same act, decision and reasons."""
    def expect(ok: bool, member: str) -> None:
        if not ok:
            raise StatementMismatchError(member)

    expect(isinstance(asked, dict) and asked.get("schema") == "prooftask.agent-signature-request/v1"
           and asked.get("recorded") is False and isinstance(asked.get("statement"), dict)
           and isinstance(asked.get("canonical"), str), "schema")
    statement, canonical = asked["statement"], asked["canonical"]
    request = body if isinstance(body, dict) else {}
    given = request["input"] if isinstance(request.get("input"), dict) else request
    try:
        parsed = json.loads(canonical)
    except ValueError:
        parsed = None
    expect(parsed == statement, "canonical")
    expect(asked.get("digest") == "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest(), "digest")
    if statement.get("schema") == _BATCH_ACT:
        expect(statement.get("act") == "CONFIRM_COUNT" and given.get("action") == "confirm", "act")
        expect(project_id is None or statement.get("taskId") == project_id, "taskId")
        return
    expect(statement.get("schema") == _ACT_STATEMENT and statement.get("actorKind") == "AGENT", "schema")
    decides = isinstance(given.get("submissionId"), str)
    delivers = not decides and isinstance(given.get("items"), list)
    expect(statement.get("act") == ("DECISION" if decides else "DELIVERY" if delivers else "AGREEMENT"), "act")
    if not decides:
        expect(statement.get("decision") is None, "decision")
        return
    decision = statement["decision"] if isinstance(statement.get("decision"), dict) else {}
    expect(statement.get("deliveryId") == "urn:uuid:" + given["submissionId"], "deliveryId")
    expect(decision.get("action") == given.get("action"), "decision.action")
    expect(_text(decision.get("note")) == _text(given.get("reason")), "decision.note")

    def rows(value: Any) -> Any:
        return sorted((str(c.get("criterionId")), str(c.get("verdict")), _text(c.get("note"))) for c in value or [])
    expect(rows(decision.get("criteria")) == rows(given.get("criteria")), "decision.criteria")


def sign_request(sign: Sign, asked: Any, body: Dict[str, Any], project_id: Optional[str] = None,
                 review: Optional[Review] = None) -> Dict[str, Any]:
    """Check the statement and return the request to send, with its signature."""
    check_agent_statement(asked, body, project_id)
    if review is not None:
        review(asked["statement"], body)
    signature = sign(asked["canonical"].encode("utf-8"))
    return {**body, "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")}
