"""CE-16 lifecycle/retention, minimized audit, and logical deletion."""
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from app.core.demo_repository import DemoRepository
from app.main import create_app
from tests.test_intake import draft_for

BASE="/api/v1/demo/workspaces"
ROOT=Path(__file__).resolve().parents[2]
TABLES=("demo_workspaces","demo_submissions","demo_assistance","demo_recovery","demo_alert_feeds",
        "demo_workspace_privacy","demo_privacy_audit")


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db=Path(self.temp.name)/"events.sqlite3"
        self.client=TestClient(create_app(self.db))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__,None,None,None)
        self.state=self.client.post(BASE).json()
        self.path=BASE+"/"+self.state["workspace_id"]

    def report(self, channel="call", path=None, key=None, status=200):
        sample=json.loads(next((ROOT/"examples").glob(f"*-{channel}.json")).read_text())
        body={"submission_id":key or str(uuid4()),"event":sample}
        r=self.client.post((path or self.path)+"/events",json=body)
        self.assertEqual(r.status_code,status,r.text)
        return r.json(), body

    def privacy(self,path=None):
        r=self.client.get((path or self.path)+"/privacy")
        self.assertEqual(r.status_code,200,r.text)
        return r.json()

    def delete_body(self,view):
        return {"confirm_workspace_id":view["workspace_id"],
                "expected_workspace_revision":view["workspace_revision"],
                "expected_privacy_revision":view["privacy"]["revision"],"confirm_delete":True}

    def test_policy_and_minimal_audit_only_successful_mutations(self):
        p=self.privacy()
        self.assertEqual(p["privacy"],self.state["privacy"])
        start=datetime.fromisoformat(p["privacy"]["policy_started_at"])
        end=datetime.fromisoformat(p["privacy"]["expires_at"])
        self.assertEqual(end-start,timedelta(days=30))
        self.assertEqual([x["action"] for x in p["recent_audit"]],["workspace_created"])
        state,body=self.report()
        self.assertEqual(self.client.post(self.path+"/events",json=body).json(),state)
        self.client.post(self.path+"/intake/preview",json=draft_for("sms"))
        view=self.privacy()
        self.assertEqual([x["action"] for x in view["recent_audit"]],["report_accepted","workspace_created"])
        self.assertTrue(all(set(x)=={"action","recorded_at"} for x in view["recent_audit"]))
        self.assertNotIn("+12025550101",json.dumps(view))
        self.assertEqual(view["report_count"],1)

    def test_withdrawal_blocks_both_ingestion_paths_and_old_preview(self):
        state,body=self.report()
        review=self.client.post(self.path+"/intake/preview",json=draft_for("sms")).json()
        r=self.client.post(self.path+"/privacy/withdraw",json={"expected_privacy_revision":0,"confirm_withdraw":True})
        self.assertEqual(r.status_code,200,r.text)
        self.assertIsNotNone(r.json()["privacy"]["intake_withdrawn_at"])
        self.assertEqual(r.json()["privacy"]["revision"],1)
        for path,payload in (("/events",body),("/intake/preview",draft_for("web")),("/intake/confirm",{
                "draft":review["draft"],"preview_token":review["preview_token"],"consent_to_store_and_assess":True})):
            self.assertEqual(self.client.post(self.path+path,json=payload).status_code,409)
        self.assertEqual(self.client.get(self.path).json()["events"],state["events"])
        with TestClient(create_app(self.db)) as fresh:
            self.assertEqual(fresh.post(self.path+"/events",json=body).status_code,409)
        self.assertEqual(self.client.post(self.path+"/privacy/withdraw",json={"expected_privacy_revision":0,"confirm_withdraw":True}).status_code,409)
        self.assertEqual(self.privacy()["report_count"],1)

    def test_retention_only_shortens_and_stale_revision_fails(self):
        self.assertEqual(self.client.post(self.path+"/privacy/retention",json={"expected_privacy_revision":0,"days_from_now":7,"confirm_shorten":False}).status_code,422)
        self.assertEqual(self.client.post(self.path+"/privacy/retention",json={"expected_privacy_revision":0,"days_from_now":True,"confirm_shorten":True}).status_code,422)
        response=self.client.post(self.path+"/privacy/retention",json={"expected_privacy_revision":0,"days_from_now":1,"confirm_shorten":True})
        self.assertEqual(response.status_code,200,response.text)
        deadline=datetime.fromisoformat(response.json()["privacy"]["expires_at"])
        self.assertLessEqual(deadline,datetime.now(timezone.utc)+timedelta(days=1))
        for revision in (0,1):
            self.assertEqual(self.client.post(self.path+"/privacy/retention",json={"expected_privacy_revision":revision,"days_from_now":7,"confirm_shorten":True}).status_code,409)
        self.assertEqual(self.privacy()["privacy"]["revision"],1)

    def test_expiry_denies_all_payload_reads_and_writes_and_sweep_purges(self):
        state,body=self.report()
        eid=state["events"][0]["event_id"]
        with patch("app.core.privacy.utcnow",return_value=datetime.fromisoformat(state["privacy"]["expires_at"])):
            for suffix in ("","/alerts","/assistance/"+eid,"/recovery/"+eid):
                self.assertEqual(self.client.get(self.path+suffix).status_code,410,suffix)
            self.assertEqual(self.client.post(self.path+"/events",json=body).status_code,410)
            self.assertEqual(self.client.post(self.path+"/intake/preview",json=draft_for("web")).status_code,410)
            self.assertTrue(self.privacy()["privacy"]["expired"])
            repo=DemoRepository(self.db)
            from app.core.retention import sweep
            sweep(self.client.app)
            self.assertEqual(repo.purge_expired(),0)
        self.assertEqual(self.client.get(self.path).status_code,404)
        with sqlite3.connect(self.db) as conn:
            for table in TABLES:
                self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0],0,table)

    def test_purge_cascades_only_target_and_removes_assistance_recovery_alerts(self):
        self.report("web")
        state,_=self.report("call")
        state,_=self.report("sms")
        eid=state["events"][1]["event_id"]
        a=self.client.post(self.path+"/assistance/"+eid+"/answers",json={"answer_id":str(uuid4()),"expected_revision":0,"question_id":"sensitive_shared","choice":"yes"})
        self.assertEqual(a.status_code,200,a.text)
        recovery=self.client.get(self.path+"/recovery/"+eid).json()
        r=self.client.post(self.path+"/recovery/"+eid+"/updates",json={"update_id":str(uuid4()),"expected_revision":0,
                     "expected_workspace_revision":recovery["workspace_revision"],"expected_assistance_revision":recovery["assistance_revision"],
                     "change":{"kind":"evidence","event_id":eid,"status":"retained_privately"}})
        self.assertEqual(r.status_code,200,r.text)
        other=BASE+"/"+self.client.post(BASE).json()["workspace_id"]
        other_state,_=self.report("web",path=other)
        view=self.privacy()
        self.assertIn("recovery_updated",{x["action"] for x in view["recent_audit"]})
        body=self.delete_body(view)
        wrong=dict(body,confirm_workspace_id=other_state["workspace_id"])
        self.assertEqual(self.client.post(self.path+"/privacy/delete",json=wrong).status_code,409)
        self.assertEqual(self.client.post(self.path+"/privacy/delete",json=dict(body,confirm_delete=1)).status_code,422)
        self.assertEqual(self.client.post(self.path+"/privacy/delete",json=dict(body,expected_workspace_revision=0)).status_code,409)
        response=self.client.post(self.path+"/privacy/delete",json=body)
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual(response.json()["report_count"],3)
        self.assertEqual(response.json()["deletion"],"logical_workspace_purge")
        self.assertEqual(self.client.get(self.path+"/privacy").status_code,404)
        self.assertEqual(self.client.post(self.path+"/privacy/delete",json=body).status_code,404)
        self.assertEqual(self.client.get(other).json(),other_state)
        with sqlite3.connect(self.db) as conn:
            for table in TABLES:
                self.assertEqual(conn.execute(f"SELECT count(*) FROM {table} WHERE workspace_id=?",(state["workspace_id"],)).fetchone()[0],0,table)

    def test_purge_rollback_on_failure(self):
        state,_=self.report()
        before=self.privacy()
        repo=DemoRepository(self.db)
        from app.models.privacy import DeleteWorkspace
        original=repo._purge
        def failing(conn,workspace):
            original(conn,workspace)
            raise RuntimeError("simulated failure")
        with patch.object(repo,"_purge",side_effect=failing):
            with self.assertRaises(RuntimeError):
                repo.delete_workspace(UUID(state["workspace_id"]),DeleteWorkspace.model_validate(self.delete_body(before)))
        self.assertEqual(self.privacy(),before)
        self.assertEqual(self.client.get(self.path).json(),state)

    def test_legacy_workspace_backfill_once(self):
        old_id=str(uuid4())
        with sqlite3.connect(self.db) as conn:
            conn.execute("INSERT INTO demo_workspaces VALUES (?,?)",(old_id,json.dumps({"workspace_id":old_id})))
        repo=DemoRepository(self.db)
        repo.initialise()
        first=self.privacy(BASE+"/"+old_id)
        self.assertEqual(first["recent_audit"][0]["action"],"workspace_migrated")
        repo.initialise()
        self.assertEqual(self.privacy(BASE+"/"+old_id),first)

    def test_concurrent_submit_or_delete_never_leaves_orphans(self):
        view=self.privacy()
        payload=json.loads((ROOT/"examples/01-web.json").read_text())
        body={"submission_id":str(uuid4()),"event":payload}
        with ThreadPoolExecutor(max_workers=2) as pool:
            first=pool.submit(self.client.post,self.path+"/events",json=body)
            second=pool.submit(self.client.post,self.path+"/privacy/delete",json=self.delete_body(view))
            pair=(first.result().status_code,second.result().status_code)
        self.assertIn(pair,((200,409),(404,200)))
        if pair==(200,409):
            self.assertEqual(self.privacy()["report_count"],1)
        else:
            with sqlite3.connect(self.db) as conn:
                for table in TABLES:
                    self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0],0,table)
