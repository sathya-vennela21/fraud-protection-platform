"""CE-15 consent, normalized provenance, retry and end-to-end synthetic intake."""
import json
import sqlite3
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import create_app

ROOT = Path(__file__).resolve().parents[2]
BASE = "/api/v1/demo/workspaces"


def draft_for(channel, **updates):
    event = json.loads(next((ROOT / "examples").glob(f"*-{channel}.json")).read_text())
    event.pop("collection_method")
    event.pop("consent_to_store")
    event.get("context", {}).pop("sanitised_summary", None)
    return {"submission_id": str(uuid4()), "fictional_only": True, "source_method": "manual_metadata",
            **event, **updates}


class IntakeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "events.sqlite3"
        self.client = TestClient(create_app(self.db))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.path = BASE + "/" + self.client.post(BASE).json()["workspace_id"]

    def preview(self, draft, path=None, expected=200):
        response = self.client.post((path or self.path) + "/intake/preview", json=draft)
        self.assertEqual(response.status_code, expected, response.text)
        return response.json()

    def confirm(self, review, path=None, expected=200, **updates):
        body = {"draft": review["draft"], "preview_token": review["preview_token"],
                "consent_to_store_and_assess": True, **updates}
        response = self.client.post((path or self.path) + "/intake/confirm", json=body)
        self.assertEqual(response.status_code, expected, response.text)
        return response.json()

    def state(self):
        return self.client.get(self.path).json()

    def test_preview_has_no_persistence_or_alert_side_effects(self):
        before = self.state()
        feed = self.client.get(self.path+"/alerts").json()
        review = self.preview(draft_for("web"))
        self.assertEqual(review["verification_status"], "unverified")
        self.assertEqual(review["draft"]["source"]["url"], "https://rental.example")
        self.assertEqual(review["occurrence_offset"], "+0530")
        self.assertEqual(review["occurred_at_utc"], "2026-12-20T04:30:00Z")
        self.assertNotIn("event_id", review)
        self.assertNotIn("ingested_at", review)
        self.assertNotIn("consent_to_store", review["draft"])
        self.assertEqual(before, self.state())
        self.assertEqual(feed, self.client.get(self.path+"/alerts").json())
        with sqlite3.connect(self.db) as db:
            for table in ("demo_submissions", "demo_alert_feeds", "events"):
                self.assertEqual(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)

    def test_six_confirmed_sources_run_entire_pipeline(self):
        for index, channel in enumerate(("web", "email", "call", "sms", "notification", "transaction"), start=1):
            with self.subTest(channel=channel):
                draft = draft_for(channel, client="structured_api", source_method="selected_metadata_export")
                if channel == "email":
                    draft["captured_at"] = "2026-12-20T10:04:00+05:30"
                    draft["network"][0]["observed_at"] = "2026-12-20T10:03:01+05:30"
                    draft["network"][0]["origin"] = "supplied_header"
                preview = self.preview(draft)
                after = self.confirm(preview)
                self.assertEqual(after["revision"], index)
                record = after["events"][-1]
                self.assertEqual(record["event_type"], channel)
                self.assertEqual(record["source"], preview["draft"]["source"])
                self.assertEqual(record["indicators"], preview["indicators"])
                self.assertEqual(record["verification_status"], "unverified")
                self.assertEqual(record["context"]["intake"]["client"], "structured_api")
                self.assertEqual(record["context"]["intake"]["source_method"], "selected_metadata_export")
                self.assertEqual(record["context"]["intake"]["consent_scope"], "store_and_assess_synthetic_report")
                self.assertEqual(record["occurrence_offset"], "+0530")
                if channel == "email":
                    self.assertEqual(record["captured_at"], "2026-12-20T04:34:00Z")
                    self.assertEqual(record["network"][0]["observed_at"], "2026-12-20T04:33:01Z")
                    self.assertEqual(record["network"][0]["origin"], "supplied_header")
                if channel in ("call","sms"):
                    self.assertEqual(record["network"], [])
        self.assertEqual(len(after["incidents"]), 1)
        self.assertEqual(len(after["assessment"]["candidate_links"]), 7)
        self.assertEqual(len(after["assessment"]["fraud_graph"]["components"][0]["review_paths"]), 2)
        self.assertEqual(after["assessment"]["priority"], "protect_now")
        self.assertEqual(after["assessment"]["unlinked_event_ids"], [after["events"][-1]["event_id"]])
        with TestClient(create_app(self.db)) as fresh:
            self.assertEqual(fresh.get(self.path).json(), after)

    def test_tampering_and_cross_workspace_preview_are_rejected(self):
        review = self.preview(draft_for("web"))
        changed = deepcopy(review["draft"])
        changed["source"]["url"] = "https://other.example"
        self.confirm(review, expected=409, draft=changed)
        self.confirm(review, expected=409, preview_token=review["preview_token"][:-1]+"x")
        self.confirm(review, expected=422, consent_to_store_and_assess=False)
        self.confirm(review, expected=422, consent_to_store_and_assess=1)
        other = BASE+"/"+self.client.post(BASE).json()["workspace_id"]
        self.confirm(review, path=other, expected=409)
        self.assertEqual(self.state()["revision"], 0)
        self.assertEqual(self.client.get(other).json()["revision"], 0)

    def test_expired_and_restarted_preview_needs_new_review(self):
        with patch("app.services.intake.time.time", return_value=1_800_000_000):
            review = self.preview(draft_for("web"))
        with patch("app.services.intake.time.time", return_value=1_800_000_600):
            self.confirm(review, expected=409)
        current = self.preview(review["draft"])
        with TestClient(create_app(self.db)) as fresh:
            r = fresh.post(self.path+"/intake/confirm", json={"draft":current["draft"],
                           "preview_token":current["preview_token"],"consent_to_store_and_assess":True})
            self.assertEqual(r.status_code,409)
        self.assertEqual(self.state()["revision"],0)

    def test_exact_retry_and_changed_content_conflict(self):
        review = self.preview(draft_for("sms"))
        first = self.confirm(review)
        feed = self.client.get(self.path+"/alerts").json()
        self.assertEqual(self.confirm(review), first)
        self.assertEqual(self.confirm(self.preview(review["draft"])), first)
        self.assertEqual(self.client.get(self.path+"/alerts").json(), feed)
        modified = deepcopy(review["draft"])
        modified["source"]["sender_id"]="DEMO-OTHER"
        self.confirm(self.preview(modified),expected=409)
        self.assertEqual(self.state(),first)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM demo_submissions").fetchone()[0],1)

    def test_unknown_fields_live_identifiers_and_false_attestation_rejected(self):
        invalid = [
            draft_for("web", fictional_only=False),
            draft_for("web", fictional_only=1),
            draft_for("web", source={"channel":"web","url":"https://live.com"}),
            draft_for("web", source={"channel":"web","url":"https://username:SECRET@example.test"}),
            draft_for("web", source={"channel":"web","url":"https://8.8.8.8"}),
            draft_for("web", network=[{"role":"website_host","ip":"10.0.0.1","origin":"synthetic_fixture"}]),
            draft_for("email", source={"channel":"email","sender_email":"someone@live.com"}),
            draft_for("email", source={"channel":"email","message_id":"SECRET"}),
            draft_for("sms", source={"channel":"sms","sender_id":"+919999999999"}),
            draft_for("call", source={"channel":"call","caller_number":"+919999999999"}),
            draft_for("sms", source={"channel":"sms","sender_id":"DEMO","body":"SECRET"}),
            draft_for("transaction", source={"channel":"transaction","masked_reference":"****5678"}),
            draft_for("transaction", source={"channel":"transaction","merchant":"Real Store"}),
            draft_for("notification", source={"channel":"notification","package_name":"com.real.app"}),
            draft_for("web", context={"sanitised_summary":"SECRET"}),
            draft_for("web", context={"intake":{"method":"reviewed_metadata"}}),
            draft_for("web", owner_id=str(uuid4())),
            draft_for("web", occurred_at="2026-12-20T10:00:00"),
        ]
        for body in invalid:
            with self.subTest(body=body):
                result=self.preview(body,expected=422)
                self.assertNotIn("SECRET",json.dumps(result))
        self.assertEqual(self.state()["revision"],0)

    def test_legacy_submission_cannot_claim_reviewed_provenance(self):
        fixture=json.loads((ROOT/"examples/01-web.json").read_text())
        fixture["context"]["intake"]={"method":"reviewed_metadata"}
        result=self.client.post(self.path+"/events",json={"submission_id":str(uuid4()),"event":fixture})
        self.assertEqual(result.status_code,422)
        self.assertEqual(self.state()["revision"],0)

    def test_missing_workspace_rejected(self):
        self.preview(draft_for("call"),path=BASE+"/"+str(uuid4()),expected=404)
