"""Real PostgreSQL integration suite; run only against a disposable migrated test DB."""
import hashlib
import json
import os
import secrets
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from app.core.access import AccessConfig
from app.core.postgres_repository import PostgresRepository
from app.main import create_app
from app.intelligence.catalog import Catalog

ROOT=Path(__file__).resolve().parents[2]
BASE="/api/v1/demo/workspaces"
DSN=os.getenv("FRAUD_TEST_DSN")


@unittest.skipUnless(DSN,"FRAUD_TEST_DSN is required for disposable PostgreSQL tests")
class ProtectedPostgresTests(unittest.TestCase):
    def setUp(self):
        self.owners=[uuid4(),uuid4()]
        tokens=[secrets.token_urlsafe(32),secrets.token_urlsafe(32)]
        self.config=AccessConfig("protected",DSN,tuple((hashlib.sha256(t.encode()).hexdigest(),o) for t,o in zip(tokens,self.owners)))
        self.headers=[{"Authorization":"Bearer "+t} for t in tokens]
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.catalog_path = Path(self.temp.name) / "intelligence.sqlite3"
        with Catalog(self.catalog_path) as catalog:
            self.assertTrue(catalog.refresh("social_engineering"))
        self.client=TestClient(create_app(access=self.config, intelligence_path=self.catalog_path))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__,None,None,None)
        self.prefix=BASE+"/"+self.client.post(BASE,headers=self.headers[0]).json()["workspace_id"]
        self.repo=PostgresRepository(DSN,self.owners[0])

    def fixture(self, ch):
        return json.loads(next((ROOT/"examples").glob(f"*-{ch}.json")).read_text())

    def submit(self,ch,key=None,expected=200,headers=None):
        response=self.client.post(self.prefix+"/events",json={"submission_id":key or str(uuid4()),"event":self.fixture(ch)},headers=headers or self.headers[0])
        self.assertEqual(response.status_code,expected,response.text)
        return response.json()

    def test_owner_scoped_privacy_and_purge_capability(self):
        state=self.submit("web")
        state=self.submit("email")
        other_prefix=BASE+"/"+self.client.post(BASE,headers=self.headers[1]).json()["workspace_id"]
        view=self.client.get(self.prefix+"/privacy",headers=self.headers[0]).json()
        self.assertEqual(view["report_count"],2)
        self.assertEqual(self.client.get(self.prefix+"/privacy",headers=self.headers[1]).status_code,404)
        self.assertEqual(self.client.get(self.prefix+"/privacy").status_code,401)
        self.assertEqual(self.client.post(self.prefix+"/privacy/withdraw",headers=self.headers[1],json={"expected_privacy_revision":0,"confirm_withdraw":True}).status_code,404)
        withdrawn=self.client.post(self.prefix+"/privacy/withdraw",headers=self.headers[0],json={"expected_privacy_revision":0,"confirm_withdraw":True})
        self.assertEqual(withdrawn.status_code,200,withdrawn.text)
        self.submit("call",expected=409)
        body={"confirm_workspace_id":state["workspace_id"],"expected_workspace_revision":state["revision"],
              "expected_privacy_revision":1,"confirm_delete":True}
        self.assertEqual(self.client.post(self.prefix+"/privacy/delete",headers=self.headers[1],json=body).status_code,404)
        from uuid import UUID
        with PostgresRepository(DSN,self.owners[1]).transaction(write=True) as conn:
            self.assertFalse(conn.execute("SELECT fraud.purge_demo_workspace(%s)",(UUID(state["workspace_id"]),)).fetchone()[0])
        with self.repo.transaction() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM events").fetchone()[0],2)
            self.assertFalse(conn.execute("SELECT has_table_privilege(current_user,'fraud.events','DELETE')").fetchone()[0])
        result=self.client.post(self.prefix+"/privacy/delete",headers=self.headers[0],json=body)
        self.assertEqual(result.status_code,200,result.text)
        self.assertEqual(result.json()["report_count"],2)
        from app.core.postgres_repository import TABLES
        with self.repo.transaction() as conn:
            for table in TABLES:
                self.assertEqual(conn.execute("SELECT count(*) FROM "+table).fetchone()[0],0,table)
        other=self.client.get(other_prefix,headers=self.headers[1])
        self.assertEqual(other.status_code,200)
        from datetime import datetime
        with patch("app.core.privacy.utcnow",return_value=datetime.fromisoformat(other.json()["privacy"]["expires_at"])):
            self.assertEqual(self.client.get(other_prefix,headers=self.headers[1]).status_code,410)
            self.assertEqual(PostgresRepository(DSN,self.owners[1]).purge_expired(),1)
            self.assertEqual(self.client.get(other_prefix,headers=self.headers[1]).status_code,404)

    def test_reviewed_intake_persists_provenance_and_enforces_owner(self):
        from tests.test_intake import draft_for
        draft = draft_for("email", client="structured_api", source_method="selected_metadata_export")
        preview_path=self.prefix+"/intake/preview"
        confirm_path=self.prefix+"/intake/confirm"
        self.assertEqual(self.client.post(preview_path,json=draft).status_code,401)
        self.assertEqual(self.client.post(preview_path,json=draft,headers=self.headers[1]).status_code,404)
        result=self.client.post(preview_path,json=draft,headers=self.headers[0])
        self.assertEqual(result.status_code,200,result.text)
        review=result.json()
        with self.repo.transaction() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM events").fetchone()[0],0)
        body={"draft":review["draft"],"preview_token":review["preview_token"],"consent_to_store_and_assess":True}
        self.assertEqual(self.client.post(confirm_path,json=body,headers=self.headers[1]).status_code,404)
        confirmed=self.client.post(confirm_path,json=body,headers=self.headers[0])
        self.assertEqual(confirmed.status_code,200,confirmed.text)
        record=confirmed.json()["events"][0]
        self.assertEqual(record["context"]["intake"]["method"],"reviewed_metadata")
        with self.repo.transaction() as conn:
            self.assertEqual(conn.execute("SELECT context FROM events").fetchone()[0],record["context"])
        self.assertEqual(self.client.post(confirm_path,json=body,headers=self.headers[0]).json(),confirmed.json())
        self.assertEqual(self.client.get(self.prefix,headers=self.headers[0]).json(),confirmed.json())

    def test_full_replay_persists_normalized_rows_and_assistance_recovery(self):
        for ch in ("web","email","call","sms","notification","transaction"):
            state=self.submit(ch)
        self.assertEqual(len(state["events"]),6)
        self.assertEqual(len(state["incidents"]),1)
        self.assertEqual(len(state["assessment"]["candidate_links"]),7)
        self.assertEqual(state["assessment"]["priority"],"protect_now")
        detections = {d["event_id"]: d for d in state["assessment"]["detection_results"]}
        self.assertEqual(set(detections), {e["event_id"] for e in state["events"]})
        self.assertEqual(len(detections), 6)
        intelligence = state["assessment"]["intelligence_enrichment"]
        self.assertEqual(intelligence["catalog_state"], "partial")
        self.assertEqual(len(intelligence["events"]), 6)
        call_refs = next(e["references"] for e in intelligence["events"] if e["channel"] == "call")
        self.assertEqual(next(r for r in call_refs if r["reference_id"] == "SE-03")["status"], "reference_found")
        self.assertEqual(next(r for r in call_refs if r["reference_id"] == "T1566")["status"], "source_unavailable")
        sense = state["assessment"]["attack_sense"]
        self.assertEqual(len(sense["hypotheses"]),3)
        by_channel = {h["anchor"]["channel"]:h for h in sense["hypotheses"]}
        self.assertEqual(by_channel["call"]["state"],"suspected_unverified")
        self.assertEqual(by_channel["call"]["direct_support"][0]["evidence"]["channel"],"sms")
        self.assertEqual(by_channel["transaction"]["direct_support"],[])
        self.assertEqual(sense["cve_applicability"]["candidate_cves"],[])
        graph=state["assessment"]["fraud_graph"]
        self.assertEqual(len(graph["nodes"]),6)
        component=graph["components"][0]
        self.assertEqual(component["event_ids"],state["incidents"][0]["event_ids"])
        self.assertEqual(component["direct_edge_count"],7)
        self.assertEqual(len(component["review_paths"]),2)
        self.assertEqual(len(component["bridge_event_ids"]),1)
        self.assertEqual(graph["separate_observations"][0]["event_id"],state["assessment"]["unlinked_event_ids"][0])
        self.assertEqual(self.client.get(self.prefix, headers=self.headers[0]).json(), state)

        with self.repo.transaction() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM events").fetchone()[0],6)
            self.assertEqual(conn.execute("SELECT count(*) FROM demo_workspace_events").fetchone()[0],6)
            count=conn.execute("SELECT count(*) FROM indicators").fetchone()[0]
            self.assertEqual(count,sum(len(e["indicators"]) for e in state["events"]))
            self.assertEqual(conn.execute("SELECT count(*) FROM network_observations").fetchone()[0],sum(len(e["network"]) for e in state["events"]))
        eid=next(e["event_id"] for e in state["events"] if e["event_type"]=="call")
        a=self.prefix+"/assistance/"+eid
        for revision,q in enumerate(["sensitive_shared","unrecognized_payment"]):
            r=self.client.post(a+"/answers",headers=self.headers[0],json={"answer_id":str(uuid4()),"question_id":q,"choice":"yes","expected_revision":revision})
            self.assertEqual(r.status_code,200,r.text)
        rec=self.prefix+"/recovery/"+eid
        recovery=self.client.get(rec,headers=self.headers[0]).json()
        self.assertEqual(len(recovery["evidence"]),5)
        self.assertIn("report_financial_fraud",{s["step_id"] for s in recovery["steps"]})
        case=state["incidents"][0]["incident_id"]
        upd=self.client.patch(self.prefix+"/incidents/"+case,headers=self.headers[0],json={"status":"reviewed","expected_revision":state["revision"]})
        self.assertEqual(upd.status_code,200,upd.text)
        updated=self.client.get(rec,headers=self.headers[0]).json()
        recovery=self.client.post(rec+"/updates",headers=self.headers[0],json={
            "update_id":str(uuid4()),"expected_revision":updated["revision"],"expected_workspace_revision":updated["workspace_revision"],
            "expected_assistance_revision":updated["assistance_revision"],"change":{"kind":"evidence","event_id":eid,"status":"retained_privately"}
        })
        self.assertEqual(recovery.status_code,200,recovery.text)
        with TestClient(create_app(access=self.config)) as fresh:
            self.assertEqual(fresh.get(rec,headers=self.headers[0]).json(),recovery.json())
            self.assertEqual(fresh.get(self.prefix,headers=self.headers[0]).json()["incidents"][0]["status"],"reviewed")

    def test_no_cross_owner_read_or_write_and_no_unauthenticated_processing(self):
        self.submit("web")
        state=self.submit("sms")
        eid=state["events"][0]["event_id"]; case=state["incidents"][0]["incident_id"]
        for suffix in ("","/assistance/"+eid,"/recovery/"+eid,"/alerts"):
            self.assertEqual(self.client.get(self.prefix+suffix,headers=self.headers[1]).status_code,404)
            self.assertEqual(self.client.get(self.prefix+suffix).status_code,401)
        self.submit("call",expected=404,headers=self.headers[1])
        self.assertEqual(self.client.post(self.prefix+"/events",json={"submission_id":str(uuid4()),"event":self.fixture("call")}).status_code,401)
        self.assertEqual(self.client.patch(self.prefix+"/incidents/"+case,headers=self.headers[1],json={"status":"closed","expected_revision":state["revision"]}).status_code,404)
        self.assertEqual(self.client.post(self.prefix+"/assistance/"+eid+"/answers",headers=self.headers[1],json={"answer_id":str(uuid4()),"question_id":"sensitive_shared","choice":"yes","expected_revision":0}).status_code,404)
        self.assertEqual(self.client.post(self.prefix+"/recovery/"+eid+"/updates",headers=self.headers[1],json={"update_id":str(uuid4()),"expected_revision":0,"expected_workspace_revision":state["revision"],"expected_assistance_revision":0,"change":{"kind":"evidence","event_id":eid,"status":"retained_privately"}}).status_code,404)
        with PostgresRepository(DSN,self.owners[1]).transaction() as conn:
            for table in ("events","network_observations","indicators","demo_workspaces","demo_workspace_events","demo_submissions","demo_assistance","demo_recovery","demo_alert_feeds"):
                self.assertEqual(conn.execute("SELECT count(*) FROM "+table).fetchone()[0],0)
        self.assertEqual(self.client.get(self.prefix,headers=self.headers[0]).json(),state)

    def test_concurrent_idempotent_submissions_and_atomic_rollback(self):
        same=str(uuid4())
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda _: self.submit("web",same),range(4)))
        state=self.client.get(self.prefix,headers=self.headers[0]).json()
        self.assertEqual(len(state["events"]),1)
        self.submit("sms",same,expected=409)
        original=PostgresRepository.persist_event
        def failure(repo,conn,workspace_id,event):
            original(repo,conn,workspace_id,event)
            raise RuntimeError("test failure after normalized rows")
        with patch.object(PostgresRepository,"persist_event",failure):
            with self.assertRaises(RuntimeError): self.submit("email")
        self.assertEqual(self.client.get(self.prefix,headers=self.headers[0]).json(),state)
        with self.repo.transaction() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM events").fetchone()[0],1)
            self.assertEqual(conn.execute("SELECT count(*) FROM demo_submissions").fetchone()[0],1)
        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(lambda ch:self.submit(ch),("call","sms","email")))
        self.assertEqual(len(self.client.get(self.prefix,headers=self.headers[0]).json()["events"]),4)

    def test_alert_feed_owner_scope_and_persistence(self):
        state=self.submit("call")
        path=self.prefix+"/alerts"
        feed=self.client.get(path,headers=self.headers[0]).json()
        self.assertEqual(len(feed["alerts"]),1)
        aid=feed["alerts"][0]["alert_id"]
        self.assertEqual(self.client.get(path,headers=self.headers[1]).status_code,404)
        ack=path+"/"+aid+"/acknowledge"
        self.assertEqual(self.client.post(ack,headers=self.headers[1],json={"expected_revision":feed["revision"]}).status_code,404)
        self.assertEqual(self.client.post(ack,json={"expected_revision":feed["revision"]}).status_code,401)
        updated=self.client.post(ack,headers=self.headers[0],json={"expected_revision":feed["revision"]})
        self.assertEqual(updated.status_code,200,updated.text)
        self.assertIsNotNone(updated.json()["alerts"][0]["acknowledged_at"])
        self.assertEqual(self.client.get(self.prefix,headers=self.headers[0]).json(),state)
        with self.repo.transaction() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM demo_alert_feeds").fetchone()[0],1)
        with TestClient(create_app(access=self.config)) as fresh:
            self.assertEqual(fresh.get(path,headers=self.headers[0]).json(),updated.json())

    def test_rls_blocks_forged_owner_writes(self):
        import psycopg
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with self.repo.transaction(write=True) as conn:
                conn.execute("INSERT INTO fraud.demo_workspaces(owner_id,workspace_id,snapshot) VALUES (%s,%s,%s)",
                             (self.owners[1],uuid4(),"{}"))
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with self.repo.transaction(write=True) as conn:
                conn.execute("DELETE FROM fraud.demo_workspaces")
        self.assertEqual(self.client.get(self.prefix,headers=self.headers[0]).json()["revision"],0)

    def test_manual_reports_rejected_and_security_scope_missing(self):
        import psycopg
        manual={**self.fixture("web"),"collection_method":"manual_report"}
        self.assertEqual(self.client.post(self.prefix+"/events",headers=self.headers[0],json={"submission_id":str(uuid4()),"event":manual}).status_code,422)
        with psycopg.connect(DSN) as conn:
            conn.execute("SELECT set_config('app.owner_id','',true)")
            self.assertEqual(conn.execute("SELECT count(*) FROM fraud.demo_workspaces").fetchone()[0],0)
        self.assertEqual(self.client.get(self.prefix,headers=self.headers[0]).json()["revision"],0)
