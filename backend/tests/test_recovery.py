"""Recovery register, scope, progress and safety invariants."""
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import create_app

ROOT = Path(__file__).resolve().parents[2]
BASE = "/api/v1/demo/workspaces"


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name)/"events.sqlite3"
        self.client = TestClient(create_app(self.db))
        self.client.__enter__()
        self.prefix = BASE+"/"+self.client.post(BASE).json()["workspace_id"]

    def tearDown(self):
        self.client.__exit__(None,None,None)
        self.temp.cleanup()

    def add(self, channel, prefix=None):
        event = json.loads(next((ROOT/"examples").glob(f"*-{channel}.json")).read_text())
        response = self.client.post((prefix or self.prefix)+"/events",
                                    json={"submission_id":str(uuid4()),"event":event})
        self.assertEqual(response.status_code,200,response.text)
        return response.json()["events"][-1]["event_id"]

    def path(self, event_id):
        return self.prefix+"/recovery/"+event_id

    def state(self, event_id):
        r = self.client.get(self.path(event_id))
        self.assertEqual(r.status_code,200,r.text)
        return r.json()

    def update(self, state, change, key=None):
        return self.client.post(self.path(state["anchor_event_id"])+"/updates",json={
            "update_id":key or str(uuid4()),"expected_revision":state["revision"],
            "expected_workspace_revision":state["workspace_revision"],
            "expected_assistance_revision":state["assistance_revision"],"change":change,
        })

    def answer(self, eid, question, choice, rev):
        r = self.client.post(self.prefix+"/assistance/"+eid+"/answers",json={
            "answer_id":str(uuid4()),"question_id":question,"choice":choice,"expected_revision":rev,
        })
        self.assertEqual(r.status_code,200,r.text)
        return r.json()

    def test_organized_candidate_metadata_excludes_unlinked_payment(self):
        ids={ch:self.add(ch) for ch in ("web","email","call","sms","notification","transaction")}
        state=self.state(ids["call"])
        self.assertEqual({e["event_id"] for e in state["evidence"]},set(ids.values())-{ids["transaction"]})
        self.assertEqual(len(state["candidate_links"]),7)
        self.assertEqual(state["verdict"],"unverified")
        self.assertEqual(state["priority"],"verify_first")
        self.assertEqual([e["relation"] for e in state["evidence"]].count("selected_report"),1)
        self.assertTrue(all(e["verification_status"]=="unverified" for e in state["evidence"]))
        self.assertEqual([e["occurred_at"] for e in state["evidence"]],sorted(e["occurred_at"] for e in state["evidence"]))
        web=next(e for e in state["evidence"] if e["channel"]=="web")
        self.assertEqual(web["source"]["entry_point"],"browser")
        self.assertTrue(web["network"])
        self.assertTrue(web["indicators"])
        self.assertNotIn("sanitised_summary",web)
        self.assertNotIn(ids["transaction"],state["review_draft"])
        other=self.state(ids["transaction"])
        self.assertEqual(len(other["evidence"]),1)
        self.assertFalse(other["candidate_links"])
        self.assertFalse(other["selected_report_answers"])
        self.assertNotIn("report_financial_fraud",{s["step_id"] for s in other["steps"]})

    def test_assistance_drives_urgency_and_recovery_not_fraud_verdict(self):
        eid=self.add("call")
        self.answer(eid,"sensitive_shared","yes",0)
        state=self.state(eid)
        self.assertEqual(state["steps"][0]["step_id"],"contact_provider")
        self.assertEqual(state["steps"][0]["urgency"],"immediate")
        self.assertNotIn("report_financial_fraud",{s["step_id"] for s in state["steps"]})
        self.answer(eid,"unrecognized_payment","yes",1)
        state=self.state(eid)
        self.assertEqual(state["steps"][1]["step_id"],"report_financial_fraud")
        self.assertIn("unrecognized payment: yes",state["review_draft"])
        change={"kind":"step","step_id":"contact_provider","status":"reported_done"}
        r=self.update(state,change)
        self.assertEqual(r.status_code,200,r.text)
        done=r.json()
        self.assertEqual(done["steps"][0]["status"],"reported_done")
        self.assertEqual(done["steps"][0]["urgency"],"immediate")
        self.assertEqual(done["verdict"],"unverified")
        self.answer(eid,"unrecognized_payment","no",2)
        self.assertNotIn("report_financial_fraud",{s["step_id"] for s in self.state(eid)["steps"]})

    def test_uncertain_exposure_has_conditional_provider_step(self):
        eid=self.add("call")
        self.answer(eid,"sensitive_shared","unsure",0)
        state=self.state(eid)
        self.assertEqual(state["steps"][0]["step_id"],"contact_provider")
        self.assertIn("If you may have",state["steps"][0]["instruction"])

    def test_retention_progress_persists_without_mutating_originals(self):
        eid=self.add("call")
        before=self.client.get(self.prefix).json()
        state=self.state(eid)
        self.assertEqual(state["revision"],0)
        material={"kind":"evidence","event_id":eid,"status":"retained_privately"}
        response=self.update(state,material)
        self.assertEqual(response.status_code,200,response.text)
        saved=response.json()
        self.assertEqual(saved["evidence"][0]["status"],"retained_privately")
        self.assertIsNotNone(saved["evidence"][0]["status_recorded_at"])
        self.assertIn("retained privately",saved["review_draft"])
        self.assertEqual(self.client.get(self.prefix).json(),before)
        with TestClient(create_app(self.db)) as second:
            self.assertEqual(second.get(self.path(eid)).json(),saved)

    def test_idempotency_revisions_and_reversible_progress(self):
        eid=self.add("call"); state=self.state(eid)
        key=str(uuid4())
        change={"kind":"evidence","event_id":eid,"status":"retained_privately"}
        first=self.update(state,change,key)
        self.assertEqual(first.status_code,200,first.text)
        self.assertEqual(self.update(state,change,key).json(),first.json())
        self.assertEqual(self.update(state,{**change,"status":"unavailable"},key).status_code,409)
        self.assertEqual(self.update(state,{**change,"status":"unavailable"}).status_code,409)
        second=self.update(first.json(),{**change,"status":"unavailable"})
        self.assertEqual(second.status_code,200,second.text)
        self.assertEqual(second.json()["evidence"][0]["status"],"unavailable")

    def test_context_revision_invalidates_old_checklist(self):
        eid=self.add("call"); state=self.state(eid)
        change={"kind":"step","step_id":"preserve_evidence","status":"reported_done"}
        self.answer(eid,"sensitive_shared","yes",0)
        self.assertEqual(self.update(state,change).status_code,409)
        state=self.state(eid)
        self.add("web")
        self.assertEqual(self.update(state,change).status_code,409)
        self.assertEqual(self.update(self.state(eid),change).status_code,200)

    def test_cross_scope_and_nonapplicable_steps_rejected(self):
        eid=self.add("call"); unlinked=self.add("transaction")
        other_prefix=BASE+"/"+self.client.post(BASE).json()["workspace_id"]
        other=self.add("web",other_prefix)
        state=self.state(eid)
        for target in (unlinked,other,str(uuid4())):
            self.assertEqual(self.update(state,{"kind":"evidence","event_id":target,"status":"retained_privately"}).status_code,404)
        self.assertEqual(self.update(state,{"kind":"step","step_id":"report_financial_fraud","status":"reported_done"}).status_code,409)
        self.assertEqual(self.client.get(self.path(other)).status_code,404)
        self.assertEqual(self.state(unlinked)["revision"],0)
        # Candidate member is included but its own selected-report ledger stays independent.
        web=self.add("web")
        self.add("sms")
        state=self.state(eid)
        r=self.update(state,{"kind":"evidence","event_id":web,"status":"retained_privately"})
        self.assertEqual(r.status_code,200,r.text)
        self.assertEqual(self.state(web)["revision"],0)

    def test_no_upload_or_free_text_inputs(self):
        eid=self.add("call"); state=self.state(eid)
        fake_secret="secret-like-test-value"
        r=self.update(state,{"kind":"evidence","event_id":eid,"status":"retained_privately","note":fake_secret})
        self.assertEqual(r.status_code,422,r.text)
        self.assertNotIn(fake_secret,r.text)
        self.assertEqual(self.update(state,{"kind":"step","step_id":"preserve_evidence","status":"paid_back"}).status_code,422)
        self.assertEqual(self.state(eid)["revision"],0)
