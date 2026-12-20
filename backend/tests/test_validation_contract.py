"""Additional Day 1 negative and cross-channel contract tests (synthetic only)."""
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from fastapi.testclient import TestClient
from app.main import create_app
from app.models.event import EventRecord


class ValidationContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "events.sqlite3"
        self.client = TestClient(create_app(self.db))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.tmp.cleanup()

    @staticmethod
    def payload(source=None, **extra):
        return {
            "source": source if source is not None else {"channel": "web", "url": "https://rental.example"},
            "occurred_at": "2026-12-20T10:00:00+05:30",
            "collection_method": "synthetic_fixture",
            "consent_to_store": True,
            **extra,
        }

    def post(self, body, status=201):
        response = self.client.post("/api/v1/events", json=body)
        self.assertEqual(response.status_code, status, response.text)
        return response.json()

    def test_every_example_matches_output_contract_and_retrieval(self):
        root = Path(__file__).resolve().parents[2] / "examples"
        channels = set()
        for fixture in sorted(root.glob("*.json")):
            with self.subTest(fixture=fixture.name):
                body = json.loads(fixture.read_text(encoding="utf-8"))
                event = self.post(body)
                validated = EventRecord.model_validate(event)
                channels.add(validated.event_type)
                self.assertEqual(validated.verification_status, "unverified")
                self.assertIsNone(validated.risk_score)
                self.assertIsNone(validated.incident_id)
                self.assertEqual(validated.related_event_ids, [])
                self.assertEqual(self.client.get(f"/api/v1/events/{validated.event_id}").json(), event)
        self.assertEqual(channels, {"web", "sms", "call", "email", "transaction", "notification"})

    def test_unknown_nested_fields_and_verdicts_rejected_without_echo(self):
        invalid = [
            self.payload({"channel":"sms","sender_id":"DEMO","otp":"DEMO-SECRET"}),
            self.payload(context={"claimed_organisation":"DEMO","password":"DEMO-SECRET"}),
            self.payload(event_id="00000000-0000-4000-8000-000000000001"),
            self.payload(incident_id="00000000-0000-4000-8000-000000000001"),
            self.payload(related_event_ids=[]),
            self.payload(verification_status="verified"),
            self.payload({"channel":"unsupported","anything":"DEMO-SECRET"}),
        ]
        for body in invalid:
            with self.subTest(body=body):
                result=self.post(body,422)
                self.assertNotIn("DEMO-SECRET",json.dumps(result))
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0],0)

    def test_url_minimisation_across_every_link_channel_and_database(self):
        link="https://Rental.Example/path?token=DEMO-SECRET#fragment"
        sources=[
            ({"channel":"web","url":link},"url"),
            ({"channel":"sms","links":[link]},"links"),
            ({"channel":"email","links":[link]},"links"),
            ({"channel":"notification","link":link},"link"),
        ]
        for source, field in sources:
            with self.subTest(source=source):
                record=self.post(self.payload(source))
                self.assertNotIn("DEMO-SECRET",json.dumps(record))
                expected = ["https://rental.example"] if field=="links" else "https://rental.example"
                self.assertEqual(record["source"][field],expected)
        with sqlite3.connect(self.db) as db:
            self.assertTrue(all("DEMO-SECRET" not in row[0] for row in db.execute("SELECT payload FROM events")))

    def test_observation_role_bounds_and_missing_metadata(self):
        observation={"role":"reported_source","ip":"192.0.2.1","origin":"synthetic_fixture"}
        for bad in [
            {**observation,"role":"attacker"},
            {**observation,"port":0},
            {**observation,"port":65536},
            {**observation,"ip":"192.0.2.0/24"},
            {**observation,"ip":"fe80::1%eth0"},
            {**observation,"observed_at":"2026-12-20T10:00:00"},
        ]:
            self.post(self.payload(network=[bad]),422)
        self.post(self.payload(network=[observation]*31),422)
        event=self.post(self.payload({"channel":"call","caller_number":"+12025550101"}))
        self.assertEqual(event["network"], [])
        self.assertFalse(any(i["kind"]=="ip" for i in event["indicators"]))

    def test_ipv6_literals_and_known_port_do_not_imply_attribution(self):
        record=self.post(self.payload({"channel":"web","url":"https://[2001:0db8:0:0::7]:8443/path"},
            network=[{"role":"website_host","ip":"2001:0db8:0:0::7","port":8443,"origin":"synthetic_fixture"}]))
        self.assertEqual(record["source"]["url"],"https://[2001:db8::7]:8443")
        self.assertEqual(record["network"][0]["ip"],"2001:db8::7")
        self.assertEqual({i["role"] for i in record["indicators"] if i["kind"]=="ip"},{"url_host_literal","website_host"})
        self.assertEqual(record["verification_status"],"unverified")

    def test_timestamp_provenance_is_separate(self):
        before=datetime.now(timezone.utc)
        record=self.post(self.payload(captured_at="2026-12-20T10:01:00+05:30",
            network=[{"role":"mail_relay","ip":"2001:db8::5","origin":"supplied_header","observed_at":"2026-12-20T10:03:00+05:30"}]))
        event=EventRecord.model_validate(record)
        after=datetime.now(timezone.utc)
        self.assertLessEqual(before,event.ingested_at)
        self.assertLessEqual(event.ingested_at,after)
        self.assertEqual(record["occurred_at"],"2026-12-20T04:30:00Z")
        self.assertEqual(record["captured_at"],"2026-12-20T04:31:00Z")
        self.assertEqual(record["network"][0]["observed_at"],"2026-12-20T04:33:00Z")
        self.assertEqual(record["occurrence_offset"],"+0530")

    def test_bounds_and_invalid_masked_reference(self):
        for source in [
            {"channel":"sms","links":["https://rental.example"]*21},
            {"channel":"sms","sender_id":"A"*201},
            {"channel":"transaction","amount_minor":-1},
            {"channel":"transaction","masked_reference":"0000000000000000"},
        ]:
            self.post(self.payload(source),422)
        self.post(self.payload(context={"sanitised_summary":"A"*1001}),422)
        self.post(self.payload(consent_to_store=False),422)
        self.post(self.payload(occurred_at="2026-12-20T10:00:00"),422)

    def test_multiple_reports_keep_distinct_identities_no_assessment(self):
        report=self.payload({"channel":"sms","sender_id":"DEMO","links":["https://rental.example"]})
        first=self.post(report)
        second=self.post(report)
        self.assertNotEqual(first["event_id"],second["event_id"])
        self.assertEqual(first["indicators"],second["indicators"])
        self.assertIsNone(first["incident_id"])
        self.assertEqual(second["related_event_ids"],[])

    def test_malformed_id_has_generic_error(self):
        result=self.client.get("/api/v1/events/not-a-valid-id")
        self.assertEqual(result.status_code,422)
        self.assertNotIn("not-a-valid-id",result.text)


if __name__ == "__main__":
    unittest.main()
