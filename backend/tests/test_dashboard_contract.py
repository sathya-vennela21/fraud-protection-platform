"""Verify the committed dashboard data represents actual API responses."""
import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from app.main import create_app


class DashboardContractTests(unittest.TestCase):
    def test_six_dashboard_fixtures_match_ingested_records(self):
        root = Path(__file__).resolve().parents[2]
        dashboard = json.loads((root / "dashboard/src/data/events.json").read_text(encoding="utf-8"))
        expected = {record["event_type"]: record for record in dashboard}
        channels = {"web", "email", "call", "sms", "notification", "transaction"}
        self.assertEqual(len(dashboard), 6)
        self.assertEqual(set(expected), channels)

        def stable_fields(record):
            # The demo has deterministic IDs/receipt times; the server assigns its own.
            return {k: v for k, v in record.items() if k not in {"event_id", "ingested_at"}}

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "events.sqlite3"
            actual = {}
            with TestClient(create_app(db)) as client:
                for fixture in sorted((root / "examples").glob("*.json")):
                    with self.subTest(fixture=fixture.name):
                        submission = json.loads(fixture.read_text(encoding="utf-8"))
                        response = client.post("/api/v1/events", json=submission)
                        self.assertEqual(response.status_code, 201, response.text)
                        record = response.json()
                        channel = record["event_type"]
                        self.assertNotIn(channel, actual)
                        self.assertEqual(stable_fields(record), stable_fields(expected[channel]))
                        self.assertEqual(client.get(f"/api/v1/events/{record['event_id']}").json(), record)
                        actual[channel] = record
            self.assertEqual(set(actual), channels)
            self.assertEqual(len({e["event_id"] for e in actual.values()}), 6)
            with TestClient(create_app(db)) as client:
                for record in actual.values():
                    self.assertEqual(client.get(f"/api/v1/events/{record['event_id']}").json(), record)
