"""User-reported synthetic answers drive protective guidance without changing evidence."""
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import create_app

ROOT = Path(__file__).resolve().parents[2]
BASE = "/api/v1/demo/workspaces"


class AssistanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name)/"events.sqlite3"
        self.client = TestClient(create_app(self.db))
        self.client.__enter__()
        self.prefix = BASE+"/"+self.client.post(BASE).json()["workspace_id"]

    def tearDown(self):
        self.client.__exit__(None,None,None)
        self.temp.cleanup()

    def fixture(self,ch):
        return json.loads(next((ROOT/"examples").glob(f"*-{ch}.json")).read_text())

    def add(self,ch,prefix=None):
        event = self.fixture(ch)
        r=self.client.post((prefix or self.prefix)+"/events",json={"submission_id":str(uuid4()),"event":event})
        self.assertEqual(r.status_code,200,r.text)
        state=r.json()
        return state["events"][-1]["event_id"],state

    def path(self,eid):
        return self.prefix+"/assistance/"+eid

    def answer(self,eid,q,choice,rev,key=None,expected=200):
        r=self.client.post(self.path(eid)+"/answers",json={"answer_id":key or str(uuid4()),"question_id":q,"choice":choice,"expected_revision":rev})
        self.assertEqual(r.status_code,expected,r.text)
        return r.json()

    def test_disclosure_immediate_guidance_and_recovery(self):
        eid,before=self.add("call")
        initial=self.client.get(self.path(eid)).json()
        self.assertEqual(initial["priority"],"verify_first")
        self.assertEqual(initial["question"]["question_id"],"sensitive_shared")
        yes=self.answer(eid,"sensitive_shared","yes",0)
        self.assertEqual(yes["priority"],"protect_now")
        self.assertEqual(yes["stage"],"reported_disclosure")
        self.assertEqual(yes["actions"][0]["code"],"contact_provider_now")
        self.assertEqual(yes["question"]["question_id"],"unrecognized_payment")
        paid=self.answer(eid,"unrecognized_payment","yes",1)
        self.assertTrue(paid["recovery_review_recommended"])
        self.assertEqual(paid["stage"],"reported_unrecognized_payment")
        self.assertIn("report_financial_fraud",[a["code"] for a in paid["actions"]])
        self.answer(eid,"ongoing_contact","yes",2)
        final=self.answer(eid,"provider_contacted","yes",3)
        self.assertIsNone(final["question"])
        self.assertEqual(final["verdict"],"unverified")
        self.assertIn("provider_followup",[a["code"] for a in final["actions"]])
        self.assertEqual(self.client.get(self.prefix).json(),before)
        with TestClient(create_app(self.db)) as other:
            self.assertEqual(other.get(self.path(eid)).json(),final)

    def test_no_disclosure_no_payment_does_not_claim_safe(self):
        eid,_=self.add("call")
        self.answer(eid,"sensitive_shared","no",0)
        self.answer(eid,"unrecognized_payment","no",1)
        final=self.answer(eid,"ongoing_contact","no",2)
        self.assertEqual(final["priority"],"verify_first")
        self.assertIsNone(final["question"])
        self.assertFalse(final["recovery_review_recommended"])

    def test_original_disclosure_conflict_remains_protect_now(self):
        eid,_=self.add("transaction")
        original=self.client.get(self.path(eid)).json()
        self.assertEqual(original["priority"],"protect_now")
        response=self.answer(eid,"sensitive_shared","no",0)
        self.assertEqual(response["priority"],"protect_now")
        self.assertTrue(any("conflicts" in n for n in response["observations"]))

    def test_answer_idempotency_revision_and_correction(self):
        eid,_=self.add("call")
        key=str(uuid4())
        yes=self.answer(eid,"sensitive_shared","yes",0,key)
        self.assertEqual(self.answer(eid,"sensitive_shared","yes",0,key),yes)
        self.answer(eid,"sensitive_shared","no",1,key,409)
        self.answer(eid,"unrecognized_payment","no",0,expected=409)
        self.answer(eid,"provider_contacted","yes",1,expected=409)
        corrected=self.answer(eid,"sensitive_shared","no",1)
        self.assertEqual(corrected["priority"],"verify_first")
        self.assertEqual(corrected["revision"],2)
        self.assertEqual(corrected["answers"][0]["choice"],"no")

    def test_never_append_to_unrelated_event_or_workspace(self):
        call,_=self.add("call")
        tx,_=self.add("transaction")
        self.answer(tx,"sensitive_shared","yes",0)
        self.assertEqual(self.client.get(self.path(call)).json()["revision"],0)
        self.assertEqual(self.client.get(self.path(call)).json()["priority"],"verify_first")
        other=BASE+"/"+self.client.post(BASE).json()["workspace_id"]
        self.assertEqual(self.client.get(other+"/assistance/"+tx).status_code,404)
        self.assertEqual(self.client.post(other+"/assistance/"+tx+"/answers",json={"answer_id":str(uuid4()),"question_id":"sensitive_shared","choice":"yes","expected_revision":0}).status_code,404)

    def test_unknown_and_invalid_answers_are_safe(self):
        eid,_=self.add("web")
        uncertain=self.answer(eid,"sensitive_shared","unsure",0)
        self.assertEqual(uncertain["priority"],"verify_first")
        self.assertIn("check_possible_exposure",[a["code"] for a in uncertain["actions"]])
        bad=self.client.post(self.path(eid)+"/answers",json={"answer_id":str(uuid4()),"question_id":"unrecognized_payment","choice":"123456","expected_revision":1})
        self.assertEqual(bad.status_code,422)
        self.assertNotIn("123456",bad.text)
        self.assertEqual(self.client.get(self.path(eid)).json()["revision"],1)
