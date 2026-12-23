"""Persistent synthetic workspace, automatic correlation, lifecycle, and isolation."""
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import create_app
from app.models.workspace import DemoSubmission
from app.core.demo_repository import DemoRepository

ROOT = Path(__file__).resolve().parents[2]
BASE = "/api/v1/demo/workspaces"


class DemoIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "events.sqlite3"
        self.client = TestClient(create_app(self.db))
        self.client.__enter__()
        self.prefix = BASE + "/" + self.client.post(BASE).json()["workspace_id"]

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def submit(self, event, prefix=None, key=None, expected=200):
        response = self.client.post((prefix or self.prefix)+"/events",
                                    json={"submission_id": key or str(uuid4()), "event": event})
        self.assertEqual(response.status_code, expected, response.text)
        return response.json()

    def fixture(self, channel):
        return json.loads(next((ROOT/"examples").glob(f"*-{channel}.json")).read_text())

    def scenario(self, channel, **source):
        e = self.fixture(channel)
        e["source"].update(source)
        return e

    def test_complete_scenario_and_persistence(self):
        for channel in ("web", "email", "call", "sms", "notification"):
            state = self.submit(self.fixture(channel))
        self.assertEqual(state["revision"], 5)
        self.assertEqual(state["assessment"]["priority"], "verify_first")
        self.assertEqual(len(state["assessment"]["candidate_links"]), 7)
        self.assertEqual(len(state["incidents"]), 1)
        case_id = state["incidents"][0]["incident_id"]
        state = self.submit(self.fixture("transaction"))
        self.assertEqual(state["assessment"]["priority"], "protect_now")
        self.assertEqual(state["incidents"][0]["incident_id"], case_id)
        transaction = next(e for e in state["events"] if e["event_type"]=="transaction")
        self.assertEqual(state["assessment"]["unlinked_event_ids"], [transaction["event_id"]])
        self.assertNotIn(transaction["event_id"], state["incidents"][0]["event_ids"])
        self.assertEqual(state["incidents"][0]["priority"], "verify_first")
        self.assertTrue(all(e["incident_id"] is None and e["risk_score"] is None for e in state["events"]))
        with TestClient(create_app(self.db)) as second:
            self.assertEqual(second.get(self.prefix).json(), state)

    def test_retry_conflict_and_manual_report_rejected(self):
        key = str(uuid4())
        event = self.fixture("web")
        one = self.submit(event, key=key)
        self.assertEqual(self.submit(event, key=key), one)
        self.submit(self.fixture("sms"), key=key, expected=409)
        self.submit({**event, "collection_method":"manual_report"}, expected=422)
        self.assertEqual(self.client.get(self.prefix).json(), one)

    def test_workspace_separation_and_unknown(self):
        other = BASE + "/" + self.client.post(BASE).json()["workspace_id"]
        first = self.submit(self.fixture("web"))
        second = self.submit(self.fixture("sms"), prefix=other)
        self.assertFalse(second["incidents"])
        self.assertEqual(len(second["events"]), 1)
        self.assertEqual(self.client.get(self.prefix).json(), first)
        self.assertEqual(self.client.get(BASE+"/"+str(uuid4())).status_code, 404)
        # Integrated demo records are not shared via the legacy lookup.
        self.assertEqual(self.client.get("/api/v1/events/"+first["events"][0]["event_id"]).status_code, 404)

    def test_review_close_reopen_and_revision_conflict(self):
        self.submit(self.fixture("web"))
        state = self.submit(self.fixture("sms"))
        case = state["incidents"][0]
        endpoint = self.prefix+"/incidents/"+case["incident_id"]
        closed = self.client.patch(endpoint,json={"status":"closed","expected_revision":state["revision"]})
        self.assertEqual(closed.status_code, 200)
        self.assertEqual(closed.json()["incidents"][0]["status"], "closed")
        self.assertEqual(self.client.patch(endpoint,json={"status":"reviewed","expected_revision":state["revision"]}).status_code,409)
        unrelated = self.submit(self.fixture("transaction"))
        self.assertEqual(unrelated["incidents"][0]["status"], "closed")
        reopened = self.submit(self.fixture("call"))
        self.assertEqual(reopened["incidents"][0]["incident_id"],case["incident_id"])
        self.assertEqual(reopened["incidents"][0]["status"],"candidate")

    def test_separate_groups_merge_only_with_direct_bridge(self):
        self.submit(self.fixture("web"))
        first = self.submit(self.scenario("sms", sender_id="+12025550102"))
        first_id = first["incidents"][0]["incident_id"]
        self.submit(self.scenario("web", url="https://other.example"))
        second = self.submit(self.scenario("sms", links=["https://other.example"], sender_id="+12025550103"))
        self.assertEqual(len(second["incidents"]),2)
        second_id = next(c["incident_id"] for c in second["incidents"] if c["incident_id"]!=first_id)
        # A new email carrying both reported origins provides direct bridge edges.
        final = self.submit(self.scenario("email", links=["https://rental.example","https://other.example"]))
        self.assertEqual(len(final["incidents"]),1)
        self.assertEqual(final["incidents"][0]["incident_id"],first_id)
        self.assertEqual(final["incidents"][0]["superseded_ids"],[second_id])

    def test_concurrent_same_workspace_no_lost_events(self):
        repo = DemoRepository(self.db)
        wid = uuid4()
        state = repo.create()
        wid = state.workspace_id
        events = [DemoSubmission.model_validate({"submission_id":str(uuid4()),"event":self.fixture(c)})
                  for c in ("web","sms","call","email","notification","transaction")]
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(lambda body:repo.submit(wid,body),events))
        final=repo.get(wid)
        self.assertEqual(final.revision,6)
        self.assertEqual(len(final.events),6)
        self.assertEqual(len(final.incidents),1)
