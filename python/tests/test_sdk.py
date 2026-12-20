import hashlib
import hmac
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import prooftask  # noqa: E402
from prooftask import (ConflictError, ProofTaskClient, WebhookVerificationError, construct_pulled_webhook_event,  # noqa: E402
                       construct_webhook_event, paginate, pull_webhook_events, request_id_of, sign_webhook_payload,
                       verify_webhook_signature, with_request_id)

SECRET = "whsec_test"
BODY = b'{"type":"agreement.confirmed","id":"evt"}'
NOW = 1795219200
TS = str(NOW)
SIGNATURE = "v1=" + hmac.new(SECRET.encode(), TS.encode() + b"." + BODY, hashlib.sha256).hexdigest()


class ReferenceTests(unittest.TestCase):
    def test_requires_one_selector_and_limits_inputs_before_launch(self):
        with mock.patch("subprocess.run") as launch:
            for options in ({}, {"address": "record", "expected_reference": {}}, {"address": ""},
                            {"address": "record", "predecessors": [{}] * 21}, {"address": "record", "checked_at": "now"}):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    prooftask.verify_result_reference({}, {}, verifier_path=__file__, **options)
            launch.assert_not_called()

    def test_verdict_without_selection_is_rejected_and_temporary_files_removed(self):
        with mock.patch("shutil.which", return_value=sys.executable), mock.patch("subprocess.run") as launch:
            launch.return_value = mock.Mock(returncode=0, stdout=b'{"outcome":"VERIFIED_WITH_LIMITATIONS"}')
            with self.assertRaises(prooftask.ProofTaskError):
                prooftask.verify_result_reference({}, {}, verifier_path=__file__, expected_reference={"address": "example"})
            args, options = launch.call_args
            self.assertEqual(options["env"], {})
            self.assertIn("--permission", args[0])
            self.assertTrue(any(arg.startswith("--expect-reference=") for arg in args[0]))
            self.assertFalse(os.path.exists(options["cwd"]))


class WebhookTests(unittest.TestCase):
    def test_signature_matches_documented_construction(self):
        self.assertEqual(sign_webhook_payload(SECRET, TS, BODY), SIGNATURE)
        self.assertEqual(sign_webhook_payload(SECRET, TS, BODY.decode()), SIGNATURE)
        verify_webhook_signature(SECRET, BODY, TS, SIGNATURE, now=NOW)
        verify_webhook_signature(SECRET, BODY, TS, SIGNATURE, now=NOW + 300)

    def test_rotation_grace_period_accepts_either_secret(self):
        # During a rotate-secret grace period prooftask-signature uses the earlier secret and prooftask-signature-next the new one.
        new = sign_webhook_payload("whsec_new", TS, BODY)
        headers = {"prooftask-timestamp": TS, "prooftask-signature": SIGNATURE, "prooftask-signature-next": new,
                   "prooftask-event-id": "evt", "prooftask-delivery-id": "whd"}
        for secret in (SECRET, "whsec_new", [SECRET, "whsec_new"]):
            self.assertEqual(construct_webhook_event(secret, BODY, headers, now=NOW).event_id, "evt")
        with self.assertRaises(WebhookVerificationError):
            construct_webhook_event("whsec_other", BODY, headers, now=NOW)

    def test_rejections(self):
        cases = {
            "TIMESTAMP_OUT_OF_TOLERANCE": dict(now=NOW + 301),
            "SIGNATURE_MISMATCH": dict(raw_body=BODY + b" "),
            "SIGNATURE_FORMAT_INVALID": dict(signature=SIGNATURE[3:]),
            "TIMESTAMP_INVALID": dict(timestamp="2026-11-21T00:00:00Z"),
            "MISSING_HEADER": dict(signature=None),
        }
        for code, change in cases.items():
            args = dict(secret=SECRET, raw_body=BODY, timestamp=TS, signature=SIGNATURE, now=NOW)
            args.update(change)
            with self.assertRaises(WebhookVerificationError) as raised:
                verify_webhook_signature(**args)
            self.assertEqual(raised.exception.code, code)

    def test_construct_event_reads_headers_case_insensitively(self):
        headers = {"Prooftask-Timestamp": TS, "Prooftask-Signature": SIGNATURE, "Prooftask-Event-Id": "evt", "Prooftask-Delivery-Id": "d"}
        hook = construct_webhook_event(SECRET, BODY, headers, now=NOW)
        self.assertEqual((hook.event_id, hook.delivery_id, hook.is_test, hook.event["type"]), ("evt", "d", False, "agreement.confirmed"))

    def test_pulled_event_is_verified_like_a_pushed_request(self):
        item = {"deliveryId": "whd_1", "eventId": "evt", "timestamp": TS, "signature": SIGNATURE, "payload": BODY.decode(), "state": "PENDING"}
        hook = construct_pulled_webhook_event(SECRET, item, now=NOW)
        self.assertEqual((hook.event_id, hook.delivery_id, hook.event["type"]), ("evt", "whd_1", "agreement.confirmed"))
        with self.assertRaises(WebhookVerificationError):
            construct_pulled_webhook_event("other", item, now=NOW)

    def test_pull_pass_handles_and_acknowledges_only_verified_rows(self):
        good = {"deliveryId": "whd_1", "eventId": "evt", "timestamp": TS, "signature": SIGNATURE, "payload": BODY.decode()}
        forged = dict(good, deliveryId="whd_2", signature="v1=" + "0" * 64)
        pages = iter([{"rows": [good, forged], "next": "c"}, {"rows": [], "next": None}])
        acks, seen = [], []

        class Client:
            def list_pending_webhook_events(self, subscription_id, after=None):
                return next(pages)

            def acknowledge_webhook_events(self, subscription_id, body):
                acks.append(body["deliveryIds"])

        result = pull_webhook_events(Client(), "wh_1", SECRET, lambda event: seen.append(event.event_id), now=lambda: NOW)
        self.assertEqual((result, seen, acks), ({"handled": 1, "rejected": 1}, ["evt"], [["whd_1"]]))


class ClientTests(unittest.TestCase):
    def test_issuer_discovery_is_json_only_and_never_moves_the_agent(self):
        paths = {"did": "/.well-known/did.json", "issuerDiscovery": "/.well-known/conformity-issuer.json"}
        urls = {key: "https://issuer.prooftask.com" + path for key, path in paths.items()}
        targets = {key + "Url": url for key, url in urls.items()}
        with mock.patch.object(ProofTaskClient, "get_agent_capabilities") as get:
            client = ProofTaskClient()
            sandbox = ProofTaskClient(origin="https://sandbox.prooftask.com")
            get.return_value = {"conformity": paths, "connection": {}}
            self.assertEqual(sandbox.issuer_urls()["did"], sandbox.origin + paths["did"])
            self.assertEqual(client.issuer_urls()["did"], client.origin + paths["did"])
            get.return_value["connection"] = targets
            self.assertEqual(client.issuer_urls(), urls)
            self.assertEqual(client.origin, "https://prooftask.com")
            with self.assertRaises(ValueError):
                sandbox.issuer_urls()
            for bad in ({"didUrl": targets["didUrl"]}, dict(targets, didUrl="https://example.org"),
                        dict(targets, issuerDiscoveryUrl=urls["issuerDiscovery"] + "?token=test")):
                get.return_value["connection"] = bad
                with self.assertRaises(ValueError):
                    client.issuer_urls()

    def test_request_ids_and_pagination(self):
        saved = with_request_id({"target": "x"})
        self.assertIs(with_request_id(saved), saved)
        self.assertEqual(request_id_of({"input": {"requestId": saved["requestId"]}}), saved["requestId"])
        pages = iter([{"rows": [1], "next": "b"}, {"rows": [2], "next": None}])
        asked = []
        rows = [r for page in paginate(lambda after: (asked.append(after), next(pages))[1]) for r in page["rows"]]
        self.assertEqual((rows, asked), ([1, 2], [None, "b"]))

    def test_every_operation_has_a_method(self):
        client = ProofTaskClient(origin="https://prooftask.example")
        for operation_id in prooftask.OPERATIONS:
            snake = "".join("_" + c.lower() if c.isupper() else c for c in operation_id).lstrip("_")
            self.assertTrue(callable(getattr(client, snake)), operation_id)
        self.assertEqual(client.url("getProject", {"id": "delivery_a/b"}), "https://prooftask.example/api/agents/v1/projects/delivery_a%2Fb")
        self.assertEqual(client.url("getCreationDocuments", {}), "https://prooftask.example/api/acceptance/legal-config")
        with self.assertRaises(ValueError):
            ProofTaskClient(origin="http://prooftask.example")

    def test_identity_handoff_ends_retries(self):
        import io
        import urllib.error
        client = ProofTaskClient(token="ptag_test", origin="https://prooftask.example")

        def unavailable(retry):
            body = {"retryable": retry, "error": "TEMPORARY" if retry else "SUBJECT_REQUIREMENTS_UNAVAILABLE",
                    "nextAction": "RETRY_AFTER" if retry else "WAIT_FOR_HUMAN"}
            return urllib.error.HTTPError("https://prooftask.example/api/agents/v1/me", 503,
                                          "Unavailable", {"retry-after": "0"}, io.BytesIO(json.dumps(body).encode()))

        with mock.patch.object(client._opener, "open", side_effect=[unavailable(True), unavailable(False)]) as op:
            with self.assertRaises(prooftask.ServiceUnavailableError) as raised:
                client.get_agent()
            self.assertEqual(op.call_count, 2)
        self.assertEqual(raised.exception.code, "SUBJECT_REQUIREMENTS_UNAVAILABLE")
        self.assertEqual(raised.exception.next_action, "WAIT_FOR_HUMAN")

    def test_typed_error(self):
        import io
        import urllib.error
        error = urllib.error.HTTPError("https://prooftask.example/api/agents/v1/me", 409, "Conflict", {}, io.BytesIO(json.dumps({"error": "REQUEST_CONFLICT", "nextAction": "REUSE_OR_CHANGE_REQUEST_ID"}).encode()))
        client = ProofTaskClient(token="ptag_test", origin="https://prooftask.example", max_retries=0)
        with mock.patch.object(client._opener, "open", side_effect=error):
            with self.assertRaises(ConflictError) as raised:
                client.get_agent()
        self.assertEqual((raised.exception.code, raised.exception.next_action, raised.exception.status), ("REQUEST_CONFLICT", "REUSE_OR_CHANGE_REQUEST_ID", 409))


if __name__ == "__main__":
    unittest.main()
