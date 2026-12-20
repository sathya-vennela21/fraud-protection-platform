"""Day 1 acceptance tests. Runnable with unittest or pytest."""
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4
from fastapi.testclient import TestClient
from app.main import create_app


def submission(source, **extra):
    return {"source": source, "occurred_at": "2026-12-20T10:00:00+05:30",
            "consent_to_store": True, "collection_method": "synthetic_fixture", **extra}


class EventTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "events.sqlite3"
        self.client = TestClient(create_app(self.db))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def submit(self, source, **extra):
        response = self.client.post("/api/v1/events", json=submission(source, **extra))
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    def test_health_and_api_schema(self):
        self.assertEqual(self.client.get("/health").json(), {"status": "ok", "schema_version": "1.0"})
        self.assertEqual(self.client.get("/openapi.json").status_code, 200)
        self.assertEqual(self.client.get("/docs").status_code, 200)

    def test_web_normalisation_and_network_provenance(self):
        e = self.submit({"channel": "web", "url": "https://Rental.Example:8443/hidden?token=secret#fragment",
                         "entry_point": "browser"},
                        network=[{"role": "website_host", "ip": "192.0.2.12", "port": 8443,
                                  "protocol": "https", "origin": "synthetic_fixture"}])
        self.assertEqual(e["source"]["url"], "https://rental.example:8443")
        self.assertNotIn("secret", str(e))
        self.assertEqual(e["occurred_at"], "2026-12-20T04:30:00Z")
        self.assertEqual(e["occurrence_offset"], "+0530")
        self.assertEqual(e["network"][0]["role"], "website_host")
        self.assertEqual(e["network"][0]["port"], 8443)
        self.assertTrue(any(i["kind"] == "domain" and i["value"] == "rental.example" for i in e["indicators"]))
        self.assertTrue(any(i["kind"] == "ip" and i["role"] == "website_host" for i in e["indicators"]))
        self.assertIsNone(e["risk_score"])
        self.assertIsNone(e["incident_id"])
        self.assertEqual(e["verification_status"], "unverified")
        self.assertEqual(e["related_event_ids"], [])
        self.assertEqual(self.client.get("/api/v1/events/" + e["event_id"]).json(), e)

    def test_sms_and_call_share_normalised_phone(self):
        sms = self.submit({"channel": "sms", "sender_id": "+12025550101",
                           "links": ["https://RENTAL.example/reset"]},
                          context={"requested_action": "share_otp"})
        call = self.submit({"channel": "call", "caller_number": "+12025550101", "direction": "incoming"})
        self.assertEqual(sms["network"], [])
        self.assertEqual(call["network"], [])
        sms_phones = {i["value"] for i in sms["indicators"] if i["kind"] == "phone"}
        call_phones = {i["value"] for i in call["indicators"] if i["kind"] == "phone"}
        self.assertEqual(sms_phones & call_phones, {"+12025550101"})
        self.assertNotEqual(sms["event_id"], call["event_id"])
        self.assertIsNone(call["incident_id"])  # Extraction is NOT correlation.

    def test_email(self):
        e = self.submit({"channel": "email", "sender_email": "Support@Rental.Example",
                         "reply_to": "Help@rental.example", "spf": "fail",
                         "links": ["https://rental.example"]},
                        network=[{"role": "mail_relay", "ip": "2001:db8::5", "origin": "supplied_header"}])
        self.assertEqual(e["source"]["sender_email"], "Support@rental.example")
        self.assertEqual(e["source"]["spf"], "fail")
        self.assertIsNone(e["network"][0]["port"])
        self.assertEqual(e["network"][0]["role"], "mail_relay")

    def test_transaction_and_notification(self):
        tx = self.submit({"channel": "transaction", "merchant": "Demo Merchant",
                          "amount_minor": 150000, "currency": "INR", "masked_reference": "****1234"})
        notification = self.submit({"channel": "notification", "package_name": "example.fakeapp",
                                    "link": "https://rental.example"})
        self.assertEqual(tx["source"]["amount_minor"], 150000)
        self.assertEqual(notification["event_type"], "notification")

    def test_rejects_invalid_and_unexpected_fields(self):
        base = {"channel": "web", "url": "https://rental.example"}
        cases = [
            submission({**base, "url": "file:///etc/passwd"}),
            submission({**base, "url": "https://user:pass@rental.example"}),
            submission({**base, "url": "https://rental.example:0"}),
            submission({**base, "url": "https://bad_host.example"}),
            submission({"channel": "call", "caller_number": "1234"}),
            {**submission(base), "occurred_at": "2026-12-20T10:00:00"},
            submission(base, network=[{"role": "website_host", "ip": "invalid", "origin": "user_report"}]),
            submission(base, network=[{"role": "website_host", "ip": "192.0.2.4",
                                       "port": 70000, "origin": "user_report"}]),
            submission(base, risk_score=95),
            submission(base, otp="do-not-echo"),
            {**submission(base), "consent_to_store": False},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                r = self.client.post("/api/v1/events", json=payload)
                self.assertEqual(r.status_code, 422, r.text)
                self.assertNotIn("do-not-echo", r.text)

    def test_unknown_event(self):
        self.assertEqual(self.client.get(f"/api/v1/events/{uuid4()}").status_code, 404)

    def test_persists_across_application_restarts(self):
        event = self.submit({"channel": "call", "caller_number": "+12025550101"})
        with TestClient(create_app(self.db)) as second:
            self.assertEqual(second.get(f"/api/v1/events/{event['event_id']}").json(), event)


if __name__ == "__main__":
    unittest.main()
