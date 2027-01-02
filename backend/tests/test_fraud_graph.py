"""CE-14 graph trace correctness, conservative association, and persisted workflow."""
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import create_app
from app.models.investigation import InvestigationAssessment
from app.services.investigation import assess
from tests.test_enrichment import record, report

ROOT = Path(__file__).resolve().parents[2]
BASE = "/api/v1/demo/workspaces"


def at(channel, source=None, action="unknown", shared="unknown", minute=0):
    event = record(report(channel, source, action=action, shared=shared))
    return event.model_copy(update={"occurred_at": event.occurred_at + timedelta(minutes=minute)})


class FraudGraphTests(unittest.TestCase):
    def events(self):
        return [record(json.loads(p.read_text())) for p in sorted((ROOT/"examples").glob("*.json"))]

    def test_six_event_replay_reconstructs_two_branches_without_transaction(self):
        events = self.events()
        result = assess(events)
        graph = result.fraud_graph
        ids = {e.event_id:e.event_type for e in events}
        self.assertEqual(len(graph.nodes),6)
        self.assertEqual(len(graph.components),1)
        component = graph.components[0]
        self.assertEqual([ids[e] for e in component.event_ids],["web","email","call","sms","notification"])
        self.assertEqual(component.direct_edge_count,7)
        self.assertEqual(component.non_direct_pair_count,3)
        self.assertEqual([ids[e] for e in component.bridge_event_ids],["sms"])
        self.assertEqual([[ids[e] for e in p.event_ids] for p in component.review_paths],
                         [["web","email","sms","notification"],["call","sms","notification"]])
        tx = graph.separate_observations[0]
        self.assertEqual(ids[tx.event_id],"transaction")
        self.assertTrue(tx.timeline_context_only)
        self.assertEqual([ids[p.event_id] for p in tx.preceding_attention_reports],["sms","call"])
        self.assertNotIn(tx.event_id,component.event_ids)
        self.assertEqual(graph.verdict,"unverified")
        self.assertEqual(result.priority,"protect_now")

    def test_each_hop_is_exact_existing_direct_edge_with_original_paths(self):
        result = assess(self.events())
        links = {(l.left_event_id,l.right_event_id):l for l in result.candidate_links}
        for group in result.fraud_graph.components:
            for path in group.review_paths:
                self.assertEqual(len(path.hops),len(path.event_ids)-1)
                self.assertEqual(len(set(path.event_ids)),len(path.event_ids))
                for hop, a, b in zip(path.hops,path.event_ids,path.event_ids[1:]):
                    self.assertEqual((hop.from_event_id,hop.to_event_id),(a,b))
                    orig = links[(a,b)]
                    self.assertGreater(hop.gap_seconds,0)
                    self.assertEqual(hop.gap_seconds,orig.gap_seconds)
                    self.assertEqual([(m.kind,m.from_field,m.to_field) for m in hop.matches],
                                     [(m.kind,m.left.field_path,m.right.field_path) for m in orig.matches])
        self.assertNotIn("+12025550101",result.fraud_graph.model_dump_json())
        self.assertNotIn("https://rental.example",result.fraud_graph.model_dump_json())

    def test_stage_provenance_and_attack_sense_refs(self):
        result=assess(self.events())
        nodes={n.channel:n for n in result.fraud_graph.nodes}
        self.assertIn("website_report",[s.code for s in nodes["web"].stages])
        sensitive=next(s for s in nodes["sms"].stages if s.code=="sensitive_request")
        self.assertEqual(sensitive.evidence_fields,["context.requested_action"])
        self.assertEqual(sensitive.finding_code,"sensitive_request")
        self.assertEqual(nodes["sms"].hypothesis_ids,[h.hypothesis_id for h in result.attack_sense.hypotheses if h.anchor.channel=="sms"])
        tx=[s.code for s in nodes["transaction"].stages]
        self.assertIn("reported_disclosure",tx)
        self.assertIn("transaction_status",tx)

    def test_benign_exact_match_has_component_but_no_attention_path(self):
        web=at("web",{"url":"https://ordinary.example"},minute=0)
        sms=at("sms",{"links":["https://ordinary.example"]},minute=1)
        a=assess([web,sms])
        self.assertEqual(len(a.candidate_links),1)
        self.assertEqual(len(a.fraud_graph.components),1)
        self.assertFalse(a.fraud_graph.components[0].review_paths)
        self.assertEqual(a.priority,"review")

    def test_same_time_match_has_no_temporal_direction(self):
        call=at("call",{"caller_number":"+12025550101"},action="share_otp")
        sms=at("sms",{"sender_id":"+12025550101"},action="share_otp")
        a=assess([call,sms])
        self.assertEqual(len(a.candidate_links),1)
        self.assertEqual(a.fraud_graph.components[0].equal_time_edge_count,1)
        self.assertFalse(a.fraud_graph.components[0].review_paths)

    def test_long_span_and_indirect_pairs_cannot_become_hop(self):
        # Alternate channels across 25-minute edges; first/last are far apart.
        events=[at("web" if i%2==0 else "sms",
                   {"url":"https://shared.example"} if i%2==0 else {"links":["https://shared.example"]},
                   action="share_otp" if i%2 else "unknown", minute=25*i) for i in range(5)]
        result=assess(events)
        c=result.fraud_graph.components[0]
        self.assertEqual(c.span_seconds,6000)
        self.assertTrue(c.spans_path_window)
        self.assertEqual(c.direct_edge_count,4)
        self.assertEqual(c.non_direct_pair_count,6)
        self.assertEqual(len(c.bridge_event_ids),3)
        for p in c.review_paths:
            self.assertLessEqual(p.span_seconds,3600)
            self.assertLessEqual(len(p.event_ids),3)
        self.assertEqual(result,assess(list(reversed(events))))

    def test_weak_context_and_nearby_payment_do_not_link(self):
        call=at("call",{"caller_number":"+12025550101"},action="share_otp")
        tx=at("transaction",{"status":"completed"},minute=1)
        other=at("transaction",{"status":"completed"},minute=31)
        web=at("web",{"url":"https://unrelated.example"},minute=2)
        result=assess([call,tx,other,web])
        self.assertFalse(result.candidate_links or result.fraud_graph.components)
        rows={r.event_id:r for r in result.fraud_graph.separate_observations}
        self.assertEqual([p.event_id for p in rows[tx.event_id].preceding_attention_reports],[call.event_id])
        self.assertFalse(rows[other.event_id].preceding_attention_reports)
        self.assertFalse(rows[web.event_id].preceding_attention_reports)
        self.assertEqual(result.priority,"verify_first")

    def test_dense_50_report_graph_has_bounded_paths(self):
        events=[]
        for i in range(50):
            ch=("web","sms","email","notification")[i%4]
            source={"url":"https://shared.example"} if ch=="web" else {"link":"https://shared.example"} if ch=="notification" else {"links":["https://shared.example"]}
            events.append(at(ch,source,action="share_otp",minute=i))
        result=assess(events)
        graph=result.fraud_graph
        self.assertEqual(len(graph.nodes),50)
        self.assertEqual(len(graph.components),1)
        c=graph.components[0]
        self.assertLessEqual(len(c.review_paths),8)
        self.assertGreater(c.omitted_representative_count,0)
        for p in c.review_paths:
            self.assertLessEqual(len(p.event_ids),6)
            self.assertLessEqual(p.span_seconds,3600)

    def test_legacy_snapshot_and_server_generated_contract(self):
        assessment=assess(self.events())
        old=assessment.model_dump()
        old.pop("fraud_graph")
        self.assertIsNone(InvestigationAssessment.model_validate(old).fraud_graph)

    def test_api_persisted_paths_idempotence_case_lifecycle_and_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            with TestClient(create_app(Path(tmp)/"events.sqlite3",intelligence_path=Path(tmp)/"missing-catalog")) as client:
                wid=client.post(BASE).json()["workspace_id"]
                url=BASE+"/"+wid
                for path in sorted((ROOT/"examples").glob("*.json")):
                    body={"submission_id":str(uuid4()),"event":json.loads(path.read_text())}
                    response=client.post(url+"/events",json=body)
                    self.assertEqual(response.status_code,200,response.text)
                state=response.json()
                self.assertEqual(len(state["incidents"]),1)
                graph=state["assessment"]["fraud_graph"]
                self.assertEqual(graph["components"][0]["event_ids"],state["incidents"][0]["event_ids"])
                self.assertEqual(len(graph["components"][0]["review_paths"]),2)
                self.assertEqual(client.get(url).json(),state)
                self.assertEqual(client.post(url+"/events",json=body).json(),state)
                other=BASE+"/"+client.post(BASE).json()["workspace_id"]
                tx=next(p for p in (ROOT/"examples").glob("*-transaction.json"))
                r=client.post(other+"/events",json={"submission_id":str(uuid4()),"event":json.loads(tx.read_text())}).json()
                self.assertFalse(r["assessment"]["fraud_graph"]["components"])
                self.assertFalse(r["assessment"]["fraud_graph"]["separate_observations"][0]["preceding_attention_reports"])
                body["event"]["fraud_graph"]={"verdict":"confirmed"}
                self.assertEqual(client.post(url+"/events",json=body).status_code,422)
