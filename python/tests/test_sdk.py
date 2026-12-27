import hashlib
import hmac
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import prooftask  # noqa: E402
from prooftask import (ConflictError, ContinuousResultsClient, ProofTaskClient, WebhookVerificationError, construct_pulled_webhook_event,  # noqa: E402
                       construct_webhook_event, paginate, pull_webhook_events, request_id_of, sign_webhook_payload,
                       verify_confirmation, verify_result, verify_webhook_signature, with_request_id)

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


# A signed result file made with a throwaway test key (not a ProofTask key), and that key's public half.
RESULT_FILE = json.loads('{"result":{"schema":"prooftask.outcome-batch/v1","taskId":"delivery_00000000-0000-4000-8000-000000000001","agreementDigest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","termsSha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","batch":{"id":"2026-10-01","start":"2026-10-01T00:00:00.000Z","end":"2026-10-02T00:00:00.000Z"},"version":1,"previousVersion":null,"previousBatch":null,"counts":{"eligible":1,"excluded":1,"pending":0,"review":0,"buyerOnly":0},"currency":"USD","unitPrice":"0.99","amount":"0.99","itemsSha256":"54077a34bb5c57f7cb413c489fc6e51f456a288332e39328155b51c8c2a91f0a","confirmation":{"method":"BUYER"},"judgedAt":"2026-10-04T01:00:00.000Z","issuedAt":"2026-10-04T01:00:00.000Z","paymentAuthorized":false,"statement":"Count of items under rules both parties agreed. Open items are not counted. ProofTask did not deliver the service, holds no money and does not order a payment."},"items":"item,at,result,reason,reopenedAt,handedOff\\r\\nc-0,2026-10-01T10:00:00.000Z,ELIGIBLE,,,false\\r\\nc-1,2026-10-01T10:01:00.000Z,EXCLUDED,REOPENED,2026-10-01T12:00:00.000Z,false\\r\\n","signature":"eyJhbGciOiJFZERTQSIsInR5cCI6InByb29mdGFzay1vdXRjb21lLWJhdGNoK2p3dCIsImtpZCI6InNkay10ZXN0In0.eyJhZ3JlZW1lbnREaWdlc3QiOiJhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhIiwiYW1vdW50IjoiMC45OSIsImJhdGNoIjp7ImVuZCI6IjIwMjYtMTAtMDJUMDA6MDA6MDAuMDAwWiIsImlkIjoiMjAyNi0xMC0wMSIsInN0YXJ0IjoiMjAyNi0xMC0wMVQwMDowMDowMC4wMDBaIn0sImNvbmZpcm1hdGlvbiI6eyJtZXRob2QiOiJCVVlFUiJ9LCJjb3VudHMiOnsiYnV5ZXJPbmx5IjowLCJlbGlnaWJsZSI6MSwiZXhjbHVkZWQiOjEsInBlbmRpbmciOjAsInJldmlldyI6MH0sImN1cnJlbmN5IjoiVVNEIiwiaXNzdWVkQXQiOiIyMDI2LTEwLTA0VDAxOjAwOjAwLjAwMFoiLCJpdGVtc1NoYTI1NiI6IjU0MDc3YTM0YmI1YzU3ZjdjYjQxM2M0ODlmYzZlNTFmNDU2YTI4ODMzMmUzOTMyODE1NWI1MWM4YzJhOTFmMGEiLCJqdWRnZWRBdCI6IjIwMjYtMTAtMDRUMDE6MDA6MDAuMDAwWiIsInBheW1lbnRBdXRob3JpemVkIjpmYWxzZSwicHJldmlvdXNCYXRjaCI6bnVsbCwicHJldmlvdXNWZXJzaW9uIjpudWxsLCJzY2hlbWEiOiJwcm9vZnRhc2sub3V0Y29tZS1iYXRjaC92MSIsInN0YXRlbWVudCI6IkNvdW50IG9mIGl0ZW1zIHVuZGVyIHJ1bGVzIGJvdGggcGFydGllcyBhZ3JlZWQuIE9wZW4gaXRlbXMgYXJlIG5vdCBjb3VudGVkLiBQcm9vZlRhc2sgZGlkIG5vdCBkZWxpdmVyIHRoZSBzZXJ2aWNlLCBob2xkcyBubyBtb25leSBhbmQgZG9lcyBub3Qgb3JkZXIgYSBwYXltZW50LiIsInRhc2tJZCI6ImRlbGl2ZXJ5XzAwMDAwMDAwLTAwMDAtNDAwMC04MDAwLTAwMDAwMDAwMDAwMSIsInRlcm1zU2hhMjU2IjoiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYiIsInVuaXRQcmljZSI6IjAuOTkiLCJ2ZXJzaW9uIjoxfQ.NtDAxB9Qy1m8m--P4BOuxG9fwkO9Q_eNON7UQEA8d67ZZ0mWgB76Q-yVjyOtfYcC6ns-0B-LSiZrc5LWzPjkAw"}')
RESULT_KEY = '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA7Nx2I2sbxRZ/IfzkFYqtP7WndVqg4t3woMpJRhXqkbo=\n-----END PUBLIC KEY-----\n'
RECORD_KEY = "ptx_" + "A" * 43
# Rules of version 3: a signed count with its separate signed confirmation, made with another throwaway test key.
COUNT_FILE = json.loads('{"result":{"schema":"prooftask.outcome-batch/v2","taskId":"delivery_00000000-0000-4000-8000-000000000001","agreementDigest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","termsSha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","batch":{"id":"2026-10-01","start":"2026-10-01T00:00:00.000Z","end":"2026-10-02T00:00:00.000Z"},"version":1,"previousVersion":null,"previousBatch":null,"counts":{"eligible":1,"excluded":1,"pending":0,"review":0,"buyerOnly":0},"currency":"USD","unitPrice":"20.00","amount":"20.00","itemsSha256":"9bc8ad75c765f81f191d8b75f78e194992ffc8e528b889dd62b236c0036f2a79","countedAt":"2026-10-05T01:00:00.000Z","issuedAt":"2026-10-05T01:00:00.000Z","paymentAuthorized":false,"statement":"Count of items under rules both parties agreed, signed when the batch was counted. Open items are not counted. This object does not say whether the buyer confirmed the count: a confirmation is a separate signed statement that names this count. ProofTask did not deliver the service, holds no money and does not order a payment."},"items":"item,at,result,reason,qualified\\r\\na,2026-10-01T10:00:00.000Z,ELIGIBLE,MATCH,true\\r\\nb,2026-10-01T10:00:00.000Z,EXCLUDED,RULE:qualified,false\\r\\n","signature":"eyJhbGciOiJFZERTQSIsInR5cCI6InByb29mdGFzay1vdXRjb21lLWJhdGNoK2p3dCIsImtpZCI6InNkay10ZXN0In0.eyJhZ3JlZW1lbnREaWdlc3QiOiJhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhIiwiYW1vdW50IjoiMjAuMDAiLCJiYXRjaCI6eyJlbmQiOiIyMDI2LTEwLTAyVDAwOjAwOjAwLjAwMFoiLCJpZCI6IjIwMjYtMTAtMDEiLCJzdGFydCI6IjIwMjYtMTAtMDFUMDA6MDA6MDAuMDAwWiJ9LCJjb3VudGVkQXQiOiIyMDI2LTEwLTA1VDAxOjAwOjAwLjAwMFoiLCJjb3VudHMiOnsiYnV5ZXJPbmx5IjowLCJlbGlnaWJsZSI6MSwiZXhjbHVkZWQiOjEsInBlbmRpbmciOjAsInJldmlldyI6MH0sImN1cnJlbmN5IjoiVVNEIiwiaXNzdWVkQXQiOiIyMDI2LTEwLTA1VDAxOjAwOjAwLjAwMFoiLCJpdGVtc1NoYTI1NiI6IjliYzhhZDc1Yzc2NWY4MWYxOTFkOGI3NWY3OGUxOTQ5OTJmZmM4ZTUyOGI4ODlkZDYyYjIzNmMwMDM2ZjJhNzkiLCJwYXltZW50QXV0aG9yaXplZCI6ZmFsc2UsInByZXZpb3VzQmF0Y2giOm51bGwsInByZXZpb3VzVmVyc2lvbiI6bnVsbCwic2NoZW1hIjoicHJvb2Z0YXNrLm91dGNvbWUtYmF0Y2gvdjIiLCJzdGF0ZW1lbnQiOiJDb3VudCBvZiBpdGVtcyB1bmRlciBydWxlcyBib3RoIHBhcnRpZXMgYWdyZWVkLCBzaWduZWQgd2hlbiB0aGUgYmF0Y2ggd2FzIGNvdW50ZWQuIE9wZW4gaXRlbXMgYXJlIG5vdCBjb3VudGVkLiBUaGlzIG9iamVjdCBkb2VzIG5vdCBzYXkgd2hldGhlciB0aGUgYnV5ZXIgY29uZmlybWVkIHRoZSBjb3VudDogYSBjb25maXJtYXRpb24gaXMgYSBzZXBhcmF0ZSBzaWduZWQgc3RhdGVtZW50IHRoYXQgbmFtZXMgdGhpcyBjb3VudC4gUHJvb2ZUYXNrIGRpZCBub3QgZGVsaXZlciB0aGUgc2VydmljZSwgaG9sZHMgbm8gbW9uZXkgYW5kIGRvZXMgbm90IG9yZGVyIGEgcGF5bWVudC4iLCJ0YXNrSWQiOiJkZWxpdmVyeV8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJ0ZXJtc1NoYTI1NiI6ImJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmIiLCJ1bml0UHJpY2UiOiIyMC4wMCIsInZlcnNpb24iOjF9.5GPyaC7hOPXtnMgy_pbGPYS2tSMSAzJSeZnZo06uYjeMQHYoPqg6u1nm8ilAapcvpOuqRBmTy7989KF7KFWTDg","confirmation":{"statement":{"schema":"prooftask.outcome-batch-confirmation/v1","taskId":"delivery_00000000-0000-4000-8000-000000000001","agreementDigest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","batch":{"id":"2026-10-01","start":"2026-10-01T00:00:00.000Z","end":"2026-10-02T00:00:00.000Z"},"version":1,"count":"cfd89c2a14cf18b63ae8ad3838f031dc0c8800d4f2df78653c7079f51c1ae279","amount":"20.00","currency":"USD","confirmation":{"method":"BUYER"},"confirmedAt":"2026-10-06T08:30:00.000Z","paymentAuthorized":false,"statement":"The buyer confirmed the signed count named here, or it was confirmed within a limit the buyer authorized in advance. It confirms that count and no other version. It is not a payment and does not order one."},"signature":"eyJhbGciOiJFZERTQSIsInR5cCI6InByb29mdGFzay1vdXRjb21lLWJhdGNoLWNvbmZpcm1hdGlvbitqd3QiLCJraWQiOiJzZGstdGVzdCJ9.eyJhZ3JlZW1lbnREaWdlc3QiOiJhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhIiwiYW1vdW50IjoiMjAuMDAiLCJiYXRjaCI6eyJlbmQiOiIyMDI2LTEwLTAyVDAwOjAwOjAwLjAwMFoiLCJpZCI6IjIwMjYtMTAtMDEiLCJzdGFydCI6IjIwMjYtMTAtMDFUMDA6MDA6MDAuMDAwWiJ9LCJjb25maXJtYXRpb24iOnsibWV0aG9kIjoiQlVZRVIifSwiY29uZmlybWVkQXQiOiIyMDI2LTEwLTA2VDA4OjMwOjAwLjAwMFoiLCJjb3VudCI6ImNmZDg5YzJhMTRjZjE4YjYzYWU4YWQzODM4ZjAzMWRjMGM4ODAwZDRmMmRmNzg2NTNjNzA3OWY1MWMxYWUyNzkiLCJjdXJyZW5jeSI6IlVTRCIsInBheW1lbnRBdXRob3JpemVkIjpmYWxzZSwic2NoZW1hIjoicHJvb2Z0YXNrLm91dGNvbWUtYmF0Y2gtY29uZmlybWF0aW9uL3YxIiwic3RhdGVtZW50IjoiVGhlIGJ1eWVyIGNvbmZpcm1lZCB0aGUgc2lnbmVkIGNvdW50IG5hbWVkIGhlcmUsIG9yIGl0IHdhcyBjb25maXJtZWQgd2l0aGluIGEgbGltaXQgdGhlIGJ1eWVyIGF1dGhvcml6ZWQgaW4gYWR2YW5jZS4gSXQgY29uZmlybXMgdGhhdCBjb3VudCBhbmQgbm8gb3RoZXIgdmVyc2lvbi4gSXQgaXMgbm90IGEgcGF5bWVudCBhbmQgZG9lcyBub3Qgb3JkZXIgb25lLiIsInRhc2tJZCI6ImRlbGl2ZXJ5XzAwMDAwMDAwLTAwMDAtNDAwMC04MDAwLTAwMDAwMDAwMDAwMSIsInZlcnNpb24iOjF9.mckkgLC4lVDMMV5nmjKG1b5hbdkn46fBfmV8y_Xjgyz7dLkJ8BO7c0AUjjmqfqOmF94hv258u4U7FLRhCwbxDw"}}')
COUNT_KEY = '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAJghnt+E8Fz19uGZS+kEJxKYxAKvuhdBnxpWA//B3dsQ=\n-----END PUBLIC KEY-----\n'


class ContinuousResultsTests(unittest.TestCase):
    def test_verify_result_checks_signature_values_and_item_list(self):
        self.assertTrue(verify_result(RESULT_FILE, RESULT_KEY))
        self.assertTrue(verify_result(json.loads(json.dumps(RESULT_FILE, sort_keys=True)), RESULT_KEY))
        changed = [
            {**RESULT_FILE, "result": {**RESULT_FILE["result"], "amount": "999.00"}},
            {**RESULT_FILE, "result": {**RESULT_FILE["result"], "note": "x"}},
            {**RESULT_FILE, "items": RESULT_FILE["items"] + "c-9,,ELIGIBLE,,,\r\n"},
            {**RESULT_FILE, "items": "", "result": {**RESULT_FILE["result"], "itemsSha256": hashlib.sha256(b"").hexdigest()}},
            {**RESULT_FILE, "signature": RESULT_FILE["signature"][:-4] + "AAAA"},
            {**RESULT_FILE, "signature": RESULT_FILE["signature"] + ".x"},
            {"result": RESULT_FILE["result"], "items": RESULT_FILE["items"]},
            None, [], "text",
        ]
        for file in changed:
            with self.subTest(file=file):
                self.assertFalse(verify_result(file, RESULT_KEY))
        for key in ("", "not a key", RESULT_KEY.replace("PUBLIC KEY", "PRIVATE-LOOKING KEY"), None):
            with self.subTest(key=key):
                self.assertFalse(verify_result(RESULT_FILE, key))

    def test_a_count_of_version_3_verifies_alone_and_its_confirmation_is_checked_separately(self):
        count = {name: COUNT_FILE[name] for name in ("result", "items", "signature")}
        said = COUNT_FILE["confirmation"]["statement"]
        self.assertEqual(COUNT_FILE["result"]["schema"], "prooftask.outcome-batch/v2")
        self.assertNotIn("confirmation", COUNT_FILE["result"])
        self.assertEqual(said["count"], hashlib.sha256(COUNT_FILE["signature"].encode()).hexdigest())
        # A count nobody confirmed is a valid count, and it is not confirmed: no error, and no word for the buyer.
        self.assertTrue(verify_result(count, COUNT_KEY))
        self.assertFalse(verify_confirmation(count, COUNT_KEY))
        self.assertFalse(verify_confirmation({**count, "confirmation": None}, COUNT_KEY))
        self.assertTrue(verify_result(COUNT_FILE, COUNT_KEY))
        self.assertTrue(verify_confirmation(COUNT_FILE, COUNT_KEY))
        self.assertTrue(verify_confirmation(json.loads(json.dumps(COUNT_FILE, sort_keys=True)), COUNT_KEY))
        with_statement = lambda **change: {**COUNT_FILE, "confirmation": {**COUNT_FILE["confirmation"], "statement": {**said, **change}}}
        changed = [
            with_statement(amount="40.00"), with_statement(count="0" * 64), with_statement(note="x"),
            with_statement(confirmation={"method": "AUTOMATIC"}),
            {**COUNT_FILE, "signature": COUNT_FILE["signature"][:-2] + "AA"},
            {**COUNT_FILE, "confirmation": {"statement": said, "signature": COUNT_FILE["signature"]}},
            {**COUNT_FILE, "confirmation": {"statement": said, "signature": COUNT_FILE["confirmation"]["signature"] + ".x"}},
            {**COUNT_FILE, "confirmation": {"statement": said}},
            {**COUNT_FILE, "confirmation": "yes"},
            {**RESULT_FILE, "confirmation": COUNT_FILE["confirmation"]},
            None, [], "text",
        ]
        for file in changed:
            with self.subTest(file=file):
                self.assertFalse(verify_confirmation(file, COUNT_KEY))
        # The two signatures are of two types: neither is accepted in the other's place.
        self.assertFalse(verify_result({**COUNT_FILE, "signature": COUNT_FILE["confirmation"]["signature"]}, COUNT_KEY))
        for key in ("", "not a key", RESULT_KEY, None):
            with self.subTest(key=key):
                self.assertFalse(verify_confirmation(COUNT_FILE, key))

    def test_helpers_send_the_record_key_wait_for_retry_after_and_raise_typed_errors(self):
        import io
        import urllib.error

        class Answer(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def refused(status, body, headers=None):
            return urllib.error.HTTPError("https://prooftask.example", status, "Refused", headers or {}, io.BytesIO(json.dumps(body).encode()))

        answer = {"accepted": 1, "unchanged": 0, "rejected": 1, "errors": [{"index": 1, "reason": "EXECUTION_RECORD_TIME_REQUIRED", "item": "c-2"}]}
        client = ContinuousResultsClient(RECORD_KEY, origin="https://prooftask.example")
        limited = refused(429, {"error": "EXECUTION_RATE_LIMITED", "retryAfterSeconds": 60}, {"retry-after": "60"})
        records = [{"item": "c-1", "at": "2026-10-01T10:00:00Z"}, {"item": "c-2"}]
        with mock.patch.object(client._opener, "open", side_effect=[limited, Answer(json.dumps(answer).encode())]) as op, mock.patch("time.sleep") as sleep:
            self.assertEqual(client.send_records(records, complete_through="2026-10-02T00:00:00Z"), answer)
            sleep.assert_called_once_with(60)
            first, second = (call.args[0] for call in op.call_args_list)
        self.assertEqual(first.data, second.data)
        self.assertEqual(json.loads(first.data), {"records": records, "completeThrough": "2026-10-02T00:00:00Z"})
        self.assertEqual((first.full_url, first.get_method(), first.get_header("Authorization")),
                         ("https://prooftask.example/api/acceptance/executions/intake", "POST", "Bearer " + RECORD_KEY))
        self.assertEqual(answer["errors"][0]["reason"] in prooftask.continuous_results.RECORD_ERROR_REASONS, True)
        with mock.patch.object(client._opener, "open", side_effect=[Answer(b'{"accepted":0,"unchanged":0,"rejected":0,"errors":[]}')]) as op:
            client.send_records([])
            self.assertEqual(op.call_args.args[0].data, b'{"records":[]}')
        # A wait of more than a minute is not slept through: the caller gets the typed error with the seconds.
        long_wait = refused(429, {"error": "EXECUTION_RATE_LIMITED"}, {"retry-after": "61"})
        with mock.patch.object(client._opener, "open", side_effect=long_wait), mock.patch("time.sleep") as sleep:
            with self.assertRaises(prooftask.RateLimitError) as raised:
                client.list_batches()
            sleep.assert_not_called()
        self.assertEqual((raised.exception.code, raised.exception.retry_after, raised.exception.operation_id), ("EXECUTION_RATE_LIMITED", 61, "list_batches"))
        for status, code, kind, call in (
                (403, "EXECUTION_FORBIDDEN_KEY_CANNOT_READ", prooftask.PermissionDeniedError, lambda: client.list_batches()),
                (404, "EXECUTION_NOT_FOUND", prooftask.NotFoundError, lambda: client.get_result("2026-10-01", version=2)),
                (400, "EXECUTION_COMPLETE_TIME_INVALID", prooftask.BadRequestError, lambda: client.send_records([], complete_through="tomorrow"))):
            with mock.patch.object(client._opener, "open", side_effect=refused(status, {"error": code})) as op:
                with self.assertRaises(kind) as raised:
                    call()
                self.assertEqual(raised.exception.code, code)
                url = op.call_args.args[0].full_url
        self.assertEqual(url, "https://prooftask.example/api/acceptance/executions/intake")
        with mock.patch.object(client._opener, "open", side_effect=[Answer(json.dumps(RESULT_FILE).encode())]) as op:
            self.assertEqual(client.get_result("2026-10-01", version=2), RESULT_FILE)
            self.assertEqual(op.call_args.args[0].full_url, "https://prooftask.example/api/acceptance/executions/intake/batches/2026-10-01/result?version=2")
            for bad in (lambda: client.get_result("../x"), lambda: client.get_result("2026-10-01", version=0), lambda: client.get_result("2026-10-01", version=True)):
                with self.assertRaises(ValueError):
                    bad()
            with self.assertRaises(TypeError):
                client.send_records({"item": "c-1"})
            self.assertEqual(op.call_count, 1)
        for key in ("ptag_" + "A" * 43, "ptx_short", None):
            with self.assertRaises(ValueError):
                ContinuousResultsClient(key)
        with self.assertRaises(ValueError):
            ContinuousResultsClient(RECORD_KEY, origin="http://prooftask.example")


if __name__ == "__main__":
    unittest.main()
