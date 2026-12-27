"""ProofTask Agent API SDK for Python: a client generated from the OpenAPI contract, webhook signature verification,
idempotent request IDs, pagination and typed errors. Standard library only.

The ``prooftask.conformity`` subpackage verifies Conformity records and their packaged timestamp evidence offline."""
from . import _generated_types as types
from ._generated_operations import API_BASE_PATH, OPERATIONS
from ._generated_types import API_VERSION
from .client import SDK_VERSION, ProofTaskClient, is_request_id, new_request_id, paginate, request_id_of, with_request_id
from .continuous_results import ContinuousResultsClient, verify_confirmation, verify_result
from .errors import (AuthenticationError, BadRequestError, ConflictError, NotFoundError, PermissionDeniedError, ProofTaskApiError,
                     ProofTaskError, ProofTaskTransportError, RateLimitError, ServiceUnavailableError, WebhookVerificationError)
from .references import verify_result_reference
from .signing import StatementMismatchError, check_agent_statement, sign_request
from .webhooks import (DEFAULT_TOLERANCE_SECONDS, DELIVERY_ID_HEADER, EVENT_ID_HEADER, NEXT_SIGNATURE_HEADER, SIGNATURE_HEADER, TIMESTAMP_HEADER, VerifiedWebhook,
                       construct_pulled_webhook_event, construct_webhook_event, pull_webhook_events, sign_webhook_payload,
                       verify_webhook_signature)

# A single delivery window is limited to 180 days. Arrange a separate
# report delivery after longer reporting periods end.
DELIVERY_PERIODS = ("P1W", "P2W", "P1M", "P3M")

__all__ = [
    "DELIVERY_PERIODS",
    "API_BASE_PATH", "API_VERSION", "OPERATIONS", "SDK_VERSION", "ProofTaskClient", "types",
    "new_request_id", "with_request_id", "is_request_id", "request_id_of", "paginate",
    "ProofTaskError", "ProofTaskApiError", "BadRequestError", "AuthenticationError", "PermissionDeniedError", "NotFoundError",
    "ConflictError", "RateLimitError", "ServiceUnavailableError", "ProofTaskTransportError", "WebhookVerificationError",
    "ContinuousResultsClient", "verify_result", "verify_confirmation",
    "StatementMismatchError", "check_agent_statement", "sign_request",
    "verify_result_reference", "verify_webhook_signature", "construct_webhook_event", "sign_webhook_payload", "VerifiedWebhook",
    "construct_pulled_webhook_event", "pull_webhook_events",
    "SIGNATURE_HEADER", "NEXT_SIGNATURE_HEADER", "TIMESTAMP_HEADER", "EVENT_ID_HEADER", "DELIVERY_ID_HEADER", "DEFAULT_TOLERANCE_SECONDS",
]
