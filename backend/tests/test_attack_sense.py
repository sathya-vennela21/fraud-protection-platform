"""CE-13 positive, negative, evidence and persisted-workflow regressions."""
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from app.intelligence.catalog import Catalog
from app.intelligence.runtime import read_catalog
from app.main import create_app
from app.models.investigation import InvestigationAssessment
from app.services.investigation import assess
from tests.test_enrichment import record, report, seed
from tests.test_intelligence import b, kev

ROOT = Path(__file__).resolve().parents[2]
BASE = "/api/v1/demo/workspaces"


class AttackSenseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)/"catalog.sqlite3"
        self.now = datetime.now(UTC)
        seed(self.path, self.now)
        with Catalog(self.path, clock=lambda: self.now) as c:
            self.assertTrue(c.refresh("cisa_kev",live=True,loader=lambda _: b(kev())))
        self.catalog = read_catalog(self.path, clock=lambda: self.now)

    def events(self):
        return [record(json.loads(p.read_text())) for p in sorted((ROOT/"examples").glob("*.json"))]

    def test_full_replay_hypotheses_and_unlinked_disclosure(self):
        events = self.events()
        result = assess(events,self.catalog)
        sense = result.attack_sense
        self.assertEqual(sense.verdict,"unverified")
        self.assertEqual(len(sense.hypotheses),3)
        pairs = {h.anchor.channel:h for h in sense.hypotheses}
        for channel, other in (("call","sms"),("sms","call")):
            h = pairs[channel]
            self.assertEqual(h.pattern_code,"possible_social_engineering")
            self.assertEqual(h.state,"suspected_unverified")
            self.assertEqual(h.anchor.evidence_fields,["context.requested_action"])
            self.assertEqual(h.anchor.finding_code,"sensitive_request")
            self.assertEqual(h.support_level,"directly_linked_reports")
            self.assertEqual(len(h.direct_support),1)
            self.assertEqual(h.direct_support[0].evidence.channel,other)
            self.assertEqual(h.direct_support[0].matched_kinds,["phone"])
            self.assertEqual({r.reference_id for r in h.references},{"SE-03","T1566","CAPEC-98"})
            self.assertTrue(all(r.status=="candidate_reference" and r.applicability=="unverified" for r in h.references))
        transaction = pairs["transaction"]
        self.assertEqual(transaction.pattern_code,"reported_sensitive_disclosure")
        self.assertEqual(transaction.state,"review_only")
        self.assertFalse(transaction.direct_support or transaction.references)
        self.assertIn(transaction.anchor.event_id,result.unlinked_event_ids)
        self.assertEqual(len(result.candidate_links),7)
        self.assertEqual(result.priority,"protect_now")
        self.assertEqual(set(sense.no_hypothesis_event_ids),
                         {e.event_id for e in events if e.event_type in {"web","email","notification"}})
        self.assertEqual(sense.cve_applicability.kev_source_status,"current")
        self.assertEqual(sense.cve_applicability.candidate_cves,[])
        self.assertEqual(sense.cve_applicability.status,"not_assessable")
        self.assertEqual(result,assess(list(reversed(events)),self.catalog))

    def test_before_disclosure_two_hypotheses_and_no_financial_loss_claim(self):
        result = assess([e for e in self.events() if e.event_type!="transaction"],self.catalog)
        self.assertEqual(result.priority,"verify_first")
        self.assertEqual(len(result.attack_sense.hypotheses),2)
        self.assertTrue(all(h.pattern_code=="possible_social_engineering" for h in result.attack_sense.hypotheses))

    def test_weak_or_benign_cues_alone_do_not_generate_suspicion(self):
        for body in (
            report("sms",{"links":["https://rental-demo.invalid"]}),
            report("web",{"url":"http://192.0.2.8:8080"}),
            report("email",{"spf":"fail","sender_email":"demo@test.invalid","reply_to":"demo@other.invalid"}),
            report("transaction",{"status":"completed"},action="make_payment"),
            report("notification",{"package_name":"com.example.app"}),
        ):
            e=record(body)
            result=assess([e],self.catalog)
            self.assertFalse(result.attack_sense.hypotheses)
            self.assertEqual(result.attack_sense.no_hypothesis_event_ids,[e.event_id])
            self.assertFalse(result.attack_sense.cve_applicability.candidate_cves)

    def test_web_request_and_installation_are_review_only(self):
        e=record(report("web",{"url":"https://safe.example"},action="share_credentials"))
        h=assess([e],self.catalog).attack_sense.hypotheses[0]
        self.assertEqual((h.pattern_code,h.state),("sensitive_request_review","review_only"))
        self.assertEqual([r.reference_id for r in h.references],["SE-03"])
        e=record(report("notification",{"package_name":"com.example.app"},action="install_app"))
        h=assess([e],self.catalog).attack_sense.hypotheses[0]
        self.assertEqual((h.pattern_code,h.state),("installation_request_review","review_only"))
        self.assertEqual([r.reference_id for r in h.references],["SE-08"])

    def test_existing_direct_support_only_never_transitive_or_same_channel(self):
        call=record(report("call",{"caller_number":"+12025550101"},action="share_otp"))
        sms=record(report("sms",{"sender_id":"+12025550101","links":["https://demo.invalid"]},action="share_otp"))
        email=record(report("email",{"links":["https://demo.invalid"]},action="share_credentials"))
        unrelated=record(report("notification",{"link":"https://other.invalid"},action="share_otp"))
        weak=record(report("sms",{"sender_id":"+12025550101"}))
        result=assess([call,sms,email,unrelated,weak],self.catalog)
        by_id={h.anchor.event_id:h for h in result.attack_sense.hypotheses}
        self.assertEqual([s.evidence.event_id for s in by_id[call.event_id].direct_support],[sms.event_id])
        self.assertEqual([s.evidence.event_id for s in by_id[email.event_id].direct_support],[sms.event_id])
        self.assertFalse(by_id[unrelated.event_id].direct_support)
        self.assertNotIn(weak.event_id,by_id)
        self.assertEqual(by_id[call.event_id].direct_support[0].anchor_fields,["source.caller_number"])
        self.assertEqual(by_id[call.event_id].direct_support[0].related_fields,["source.sender_id"])

    def test_direct_support_time_window_and_bound(self):
        call=record(report("call",{"caller_number":"+12025550101"},action="share_otp"))
        same=[record(report("sms",{"sender_id":"+12025550101"},action="share_otp")) for _ in range(7)]
        late=record(report("sms",{"sender_id":"+12025550101"},action="share_otp"))
        late=late.model_copy(update={"occurred_at":call.occurred_at+timedelta(minutes=31)})
        result=assess([late,*same,call],self.catalog)
        h=next(h for h in result.attack_sense.hypotheses if h.anchor.event_id==call.event_id)
        self.assertEqual(len(h.direct_support),5)
        self.assertEqual(h.additional_direct_support_count,2)
        self.assertNotIn(late.event_id,{s.evidence.event_id for s in h.direct_support})

    def test_missing_and_stale_catalog_is_never_a_valid_reference(self):
        e=record(report("call",action="share_otp"))
        offline=assess([e]).attack_sense
        self.assertEqual(offline.reference_context,"not_evaluated")
        self.assertEqual(offline.hypotheses[0].references,[])
        self.assertEqual(offline.cve_applicability.kev_source_status,"not_evaluated")
        stale=read_catalog(self.path,clock=lambda:self.now+timedelta(hours=49))
        sense=assess([e],stale).attack_sense
        ref=next(r for r in sense.hypotheses[0].references if r.reference_id=="T1566")
        self.assertIsNone(ref.name)
        self.assertEqual(ref.status,"source_unavailable")
        self.assertEqual(sense.cve_applicability.kev_source_status,"stale")
        self.assertFalse(sense.cve_applicability.candidate_cves)
        self.assertEqual(sense.hypotheses[0].state,offline.hypotheses[0].state)

    def test_legacy_snapshot_and_no_raw_indicator_values_in_hypothesis(self):
        e=record(report("call",{"caller_number":"+12025550101"},action="share_otp"))
        s=record(report("sms",{"sender_id":"+12025550101"},action="share_otp"))
        r=assess([e,s],self.catalog)
        sense=r.attack_sense.model_dump_json()
        self.assertNotIn("+12025550101",sense)
        raw=r.model_dump()
        raw.pop("attack_sense")
        self.assertIsNone(InvestigationAssessment.model_validate(raw).attack_sense)

    def test_persisted_snapshot_retry_and_source_degradation(self):
        with TestClient(create_app(Path(self.temp.name)/"workspaces.sqlite3",intelligence_path=self.path)) as client:
            root=BASE+"/"+client.post(BASE).json()["workspace_id"]
            submission={"submission_id":str(uuid4()),"event":report("call",action="share_otp")}
            r=client.post(root+"/events",json=submission)
            self.assertEqual(r.status_code,200,r.text)
            first=r.json()
            self.assertEqual(first["assessment"]["attack_sense"]["hypotheses"][0]["state"],"suspected_unverified")
            self.assertEqual(client.get(root).json(),first)
            with Catalog(self.path) as c:
                self.assertFalse(c.refresh("capec",live=True,loader=lambda _:b({})))
            self.assertEqual(client.post(root+"/events",json=submission).json(),first)
            second=client.post(root+"/events",json={"submission_id":str(uuid4()),"event":report("transaction",{"status":"completed"},shared="otp")}).json()
            self.assertEqual(second["assessment"]["priority"],"protect_now")
            h=next(h for h in second["assessment"]["attack_sense"]["hypotheses"] if h["anchor"]["channel"]=="call")
            self.assertEqual(next(r for r in h["references"] if r["reference_id"]=="CAPEC-98")["status"],"source_unavailable")
            self.assertFalse(second["incidents"])
            self.assertEqual(client.get(root).json(),second)

    def test_attack_sense_not_client_supplyable_and_no_network(self):
        with TestClient(create_app(Path(self.temp.name)/"events.sqlite3",intelligence_path=self.path)) as client:
            root=BASE+"/"+client.post(BASE).json()["workspace_id"]
            body=report("call",action="share_otp")
            body["attack_sense"]={"verdict":"confirmed"}
            self.assertEqual(client.post(root+"/events",json={"submission_id":str(uuid4()),"event":body}).status_code,422)
        with patch("app.intelligence.ingestion.build_opener",side_effect=AssertionError("network")):
            assess(self.events(),self.catalog)
