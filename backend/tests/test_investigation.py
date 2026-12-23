"""Day 2 positive/negative checks; all inputs are fictional."""
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import create_app
from app.models.event import EventRecord
from app.services.investigation import assess

ROOT = Path(__file__).resolve().parents[2]


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.client = TestClient(create_app(Path(self.directory.name) / "events.sqlite3"))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.directory.cleanup()

    def submit(self, source, minute=0, **extra):
        body = {"source": source, "occurred_at": f"2026-12-20T10:{minute:02}:00+05:30",
                "collection_method": "synthetic_fixture", "consent_to_store": True, **extra}
        response = self.client.post("/api/v1/events", json=body)
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    def investigate(self, events, expected=200):
        response = self.client.post("/api/v1/investigations/assess",
                                    json={"event_ids": [e["event_id"] for e in events]})
        self.assertEqual(response.status_code, expected, response.text)
        return response.json()

    def fixture_events(self):
        result = {}
        for path in sorted((ROOT / "examples").glob("*.json")):
            r = self.client.post("/api/v1/events", json=json.loads(path.read_text()))
            self.assertEqual(r.status_code, 201)
            result[r.json()["event_type"]] = r.json()
        return result

    def test_full_demo_and_early_prevention(self):
        e = self.fixture_events()
        early = self.investigate([e[k] for k in ("web", "email", "call", "sms", "notification")])
        self.assertEqual(early["priority"], "verify_first")
        self.assertEqual(early["verdict"], "unverified")
        self.assertEqual(len(early["candidate_links"]), 7)  # 4 matching origins + phone edge
        self.assertNotIn("reported_disclosure", [s["code"] for s in early["signals"]])
        full = self.investigate(list(reversed(list(e.values()))))
        self.assertEqual(full["priority"], "protect_now")
        self.assertEqual(len(full["candidate_links"]), 7)
        self.assertEqual(full["unlinked_event_ids"], [e["transaction"]["event_id"]])
        self.assertEqual(full["actions"][0]["evidence_event_ids"], [e["transaction"]["event_id"]])
        self.assertEqual(early["candidate_links"], full["candidate_links"])
        self.assertEqual(full, self.investigate(list(e.values())))
        for record in e.values():
            # No persistence or fabricated Day 1 incident annotation.
            self.assertEqual(self.client.get("/api/v1/events/" + record["event_id"]).json(), record)

    def test_time_window_boundary_and_same_channel(self):
        a = self.submit({"channel": "web", "url": "https://rental.example"}, 0)
        b = self.submit({"channel": "sms", "links": ["https://rental.example/path"]}, 30)
        c = self.submit({"channel": "email", "links": ["https://rental.example"]}, 31)
        d = self.submit({"channel": "web", "url": "https://rental.example"}, 1)
        self.assertEqual(len(self.investigate([a, b])["candidate_links"]), 1)
        self.assertFalse(self.investigate([a, c])["candidate_links"])
        self.assertFalse(self.investigate([a, d])["candidate_links"])
        self.assertEqual(self.investigate([a,b])["priority"], "review")

    def test_ip_organisation_and_domain_only_do_not_link(self):
        ctx = {"claimed_organisation": "Demo Rental"}
        net = [{"role": "website_host", "ip": "192.0.2.12", "origin": "synthetic_fixture"}]
        a = self.submit({"channel": "web", "url": "https://rental.example"}, context=ctx, network=net)
        b = self.submit({"channel": "sms", "links": ["http://rental.example"]}, 1, context=ctx, network=net)
        result = self.investigate([a, b])
        self.assertEqual(result["priority"], "insufficient_evidence")
        self.assertFalse(result["candidate_links"])
        self.assertEqual(len(result["unlinked_event_ids"]), 2)

    def test_exact_phone_preserves_source_provenance(self):
        a = self.submit({"channel": "call", "caller_number": "+12025550101"})
        b = self.submit({"channel": "sms", "sender_id": "+12025550101"}, 1)
        r = self.investigate([a,b])
        m = r["candidate_links"][0]["matches"][0]
        self.assertEqual(m["kind"], "phone")
        self.assertEqual(m["left"]["field_path"], "source.caller_number")
        self.assertEqual(m["right"]["provenance"], "derived_from_report")
        self.assertFalse(a["network"] or b["network"])
        self.assertEqual(r["verdict"], "unverified")

    def test_normal_auth_notification_and_payment_not_fraud(self):
        a = self.submit({"channel": "notification", "package_name": "example.demo"})
        b = self.submit({"channel": "transaction", "merchant": "Demo Merchant", "status": "completed"}, 1)
        r = self.investigate([a,b])
        self.assertEqual(r["priority"], "insufficient_evidence")
        self.assertFalse(r["signals"])
        self.assertFalse(r["candidate_links"])

    def test_mail_failure_only_is_review_not_confirmed(self):
        a = self.submit({"channel": "email", "spf": "fail"})
        r = self.investigate([a])
        self.assertEqual(r["priority"], "review")
        self.assertEqual(r["verdict"], "unverified")

    def test_bad_selections_are_rejected_and_no_manual_record_read(self):
        a = self.submit({"channel": "web", "url": "https://rental.example"})
        manual = self.submit({"channel": "call"}, collection_method="manual_report")
        self.investigate([], 422)
        self.investigate([a,a], 422)
        self.investigate([a]*51, 422)
        self.investigate([{"event_id": str(uuid4())}], 404)
        self.investigate([a,manual], 404)
        bad = self.client.post("/api/v1/investigations/assess", json={"event_ids":[a["event_id"]], "priority":"protect_now"})
        self.assertEqual(bad.status_code, 422)
        self.assertNotIn("protect_now", bad.text)

    def test_no_transitive_inferred_link(self):
        a = self.submit({"channel":"web","url":"https://rental.example"})
        b = self.submit({"channel":"sms","links":["https://rental.example"],"sender_id":"+12025550101"}, 1)
        c = self.submit({"channel":"call","caller_number":"+12025550101"}, 2)
        r = self.investigate([a,b,c])
        self.assertEqual(len(r["candidate_links"]), 2)
        self.assertFalse(any(l["left_event_id"]==a["event_id"] and l["right_event_id"]==c["event_id"] for l in r["candidate_links"]))

    def test_dashboard_investigation_fixtures_are_engine_generated(self):
        records = [EventRecord.model_validate(e) for e in json.loads((ROOT / "dashboard/src/data/events.json").read_text())]
        scenarios = json.loads((ROOT / "dashboard/src/data/investigation.json").read_text())
        self.assertEqual(scenarios["before_disclosure"], assess([e for e in records if e.event_type != "transaction"]).model_dump(mode="json"))
        self.assertEqual(scenarios["full_window"], assess(records).model_dump(mode="json"))
