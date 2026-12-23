"""ThreatGuard event/answer alert lifecycle, scope and persistence."""
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import create_app

ROOT=Path(__file__).resolve().parents[2]
BASE="/api/v1/demo/workspaces"


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.db=Path(self.temp.name)/"events.sqlite3"
        self.client=TestClient(create_app(self.db))
        self.client.__enter__()
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.client.__exit__,None,None,None)
        self.prefix=BASE+"/"+self.client.post(BASE).json()["workspace_id"]

    def add(self,ch,key=None):
        event=json.loads(next((ROOT/"examples").glob(f"*-{ch}.json")).read_text())
        response=self.client.post(self.prefix+"/events",json={"submission_id":key or str(uuid4()),"event":event})
        self.assertEqual(response.status_code,200,response.text)
        return response.json()

    def feed(self):
        response=self.client.get(self.prefix+"/alerts")
        self.assertEqual(response.status_code,200,response.text)
        return response.json()

    def answer(self,eid,q,choice,rev,key=None):
        response=self.client.post(self.prefix+"/assistance/"+eid+"/answers",json={"answer_id":key or str(uuid4()),"question_id":q,"choice":choice,"expected_revision":rev})
        self.assertEqual(response.status_code,200,response.text)
        return response.json()

    def ack(self,aid,revision):
        return self.client.post(self.prefix+"/alerts/"+aid+"/acknowledge",json={"expected_revision":revision})

    def test_empty_and_weak_report_no_alert(self):
        self.assertEqual(self.feed()["revision"],0)
        self.assertFalse(self.feed()["alerts"])
        self.add("web")
        self.assertFalse(self.feed()["alerts"])

    def test_event_signals_and_direct_edges_without_unlinked_attribution(self):
        ids={}
        for ch in ("web","email","call","sms","notification","transaction"):
            state=self.add(ch)
            ids[ch]=state["events"][-1]["event_id"]
        alerts=self.feed()["alerts"]
        tx=[a for a in alerts if a["anchor_event_id"]==ids["transaction"]]
        self.assertEqual({a["code"] for a in tx},{"reported_disclosure"})
        self.assertEqual(tx[0]["priority"],"protect_now")
        self.assertEqual(tx[0]["evidence_event_ids"],[ids["transaction"]])
        self.assertIsNone(tx[0]["candidate_incident_id_at_creation"])
        self.assertFalse(any(ids["transaction"] in a["evidence_event_ids"] for a in alerts if a not in tx))
        self.assertTrue(any(a["code"]=="mail_auth_anomaly" for a in alerts))
        edges={frozenset((l["left_event_id"],l["right_event_id"])) for l in state["assessment"]["candidate_links"]}
        for a in alerts:
            self.assertEqual(a["verdict"],"unverified")
            for e in a["direct_related_event_ids"]:
                self.assertIn(frozenset((a["anchor_event_id"],e)),edges)
        self.assertTrue(any(a["code"]=="candidate_match" for a in alerts))

    def test_acknowledgement_persists_and_does_not_change_evidence(self):
        key=str(uuid4()); state=self.add("call",key)
        feed=self.feed(); alert=feed["alerts"][0]
        self.assertEqual(alert["code"],"sensitive_request")
        self.assertEqual(alert["evidence_event_ids"],[state["events"][0]["event_id"]])
        self.assertEqual(self.ack(alert["alert_id"],0).status_code,409)
        response=self.ack(alert["alert_id"],feed["revision"])
        self.assertEqual(response.status_code,200,response.text)
        done=response.json()
        self.assertIsNotNone(done["alerts"][0]["acknowledged_at"])
        self.assertEqual(self.ack(alert["alert_id"],feed["revision"]).json(),done)
        self.assertEqual(self.add("call",key),state)
        self.assertEqual(self.feed(),done)
        with TestClient(create_app(self.db)) as other:
            self.assertEqual(other.get(self.prefix+"/alerts").json(),done)

    def test_assistance_escalation_and_correction_no_duplicate(self):
        state=self.add("call"); eid=state["events"][0]["event_id"]
        key=str(uuid4())
        self.answer(eid,"sensitive_shared","yes",0,key)
        first=self.feed()
        self.assertEqual({a["code"] for a in first["alerts"]},{"sensitive_request","assistance_disclosure"})
        self.answer(eid,"sensitive_shared","yes",0,key)
        self.answer(eid,"sensitive_shared","yes",1)
        self.assertEqual(self.feed(),first)
        self.answer(eid,"unrecognized_payment","yes",2)
        payment=next(a for a in self.feed()["alerts"] if a["code"]=="assistance_payment")
        self.assertEqual(payment["priority"],"protect_now")
        self.assertEqual(payment["evidence_event_ids"],[eid])
        self.assertIsNotNone(payment["answer_id"])
        self.answer(eid,"unrecognized_payment","no",3)
        withdrawn=next(a for a in self.feed()["alerts"] if a["alert_id"]==payment["alert_id"])
        self.assertIsNotNone(withdrawn["withdrawn_at"])
        self.assertEqual(self.ack(payment["alert_id"],self.feed()["revision"]).status_code,409)
        self.answer(eid,"unrecognized_payment","yes",4)
        renewed=[a for a in self.feed()["alerts"] if a["code"]=="assistance_payment"]
        self.assertEqual(len(renewed),2)
        self.assertEqual(sum(a["withdrawn_at"] is None for a in renewed),1)
        self.assertEqual(self.client.get(self.prefix).json(),state)

    def test_original_disclosure_remains_even_if_answer_conflicts(self):
        state=self.add("transaction"); eid=state["events"][0]["event_id"]; before=self.feed()
        self.answer(eid,"sensitive_shared","no",0)
        self.assertEqual(self.feed(),before)
        self.answer(eid,"sensitive_shared","yes",1)
        self.assertEqual(self.feed(),before)
        self.answer(eid,"sensitive_shared","unsure",2)
        self.assertEqual(self.feed(),before)

    def test_workspace_isolation_and_invalid_updates(self):
        self.add("call")
        feed=self.feed(); alert=feed["alerts"][0]
        other=BASE+"/"+self.client.post(BASE).json()["workspace_id"]
        self.assertFalse(self.client.get(other+"/alerts").json()["alerts"])
        self.assertEqual(self.client.post(other+"/alerts/"+alert["alert_id"]+"/acknowledge",json={"expected_revision":0}).status_code,404)
        self.assertEqual(self.ack(str(uuid4()),feed["revision"]).status_code,404)
        self.assertEqual(self.client.post(self.prefix+"/alerts/"+alert["alert_id"]+"/acknowledge",json={"expected_revision":feed["revision"],"status":"resolved"}).status_code,422)
        self.assertEqual(self.feed(),feed)

    def test_alert_atomic_rollback(self):
        from unittest.mock import patch
        from app.core.demo_repository import DemoRepository
        original=DemoRepository._save_alert_feed
        def fail(repo,conn,before,after):
            original(repo,conn,before,after)
            raise RuntimeError("simulated failure after alert write")
        with patch.object(DemoRepository,"_save_alert_feed",fail):
            with self.assertRaises(RuntimeError): self.add("call")
        self.assertFalse(self.feed()["alerts"])
        self.assertFalse(self.client.get(self.prefix).json()["events"])
