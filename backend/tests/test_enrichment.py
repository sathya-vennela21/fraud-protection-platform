"""CE-12: deterministic, read-only reference joins through the connected workflow."""
import hashlib
import json
import sqlite3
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
from app.models.event import EventSubmission
from app.models.investigation import InvestigationAssessment
from app.services.investigation import assess
from app.services.normalisation import normalise
from tests.test_intelligence import attack, b, capec
from app.intelligence.sources import BY_ID

ROOT = Path(__file__).resolve().parents[2]
BASE = "/api/v1/demo/workspaces"


def report(channel, source=None, action="unknown", shared="unknown", **extra):
    return {"source": {"channel": channel, **(source or {})}, "collection_method": "synthetic_fixture",
            "occurred_at": "2026-12-28T10:00:00+05:30", "consent_to_store": True,
            "context": {"requested_action": action, "sensitive_info_shared": shared}, **extra}


def record(body):
    return normalise(EventSubmission.model_validate(body))


def seed(path, now, official=True):
    # Tests alone use generated publisher-shaped fixtures (never installed by the application).
    with Catalog(path, clock=lambda: now) as c:
        for source in ("social_engineering", "demo_indicators", "demo_incidents"):
            assert c.refresh(source)
        if official:
            data = attack(BY_ID["attack_enterprise"])
            data["objects"][1]["external_references"][0]["external_id"] = "T1566"
            data["objects"][1]["name"] = "Phishing test reference"
            assert c.refresh("attack_enterprise", live=True, loader=lambda _: b(data))
            xml = capec()
            assert c.refresh("capec", live=True, loader=lambda _: xml)


class EnrichmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "catalog.sqlite3"
        self.now = datetime.now(UTC)
        seed(self.path, self.now)
        self.catalog = read_catalog(self.path, clock=lambda: self.now)

    def test_reference_context_from_reported_request_not_attack_verdict(self):
        event = record(report("call", action="share_otp"))
        result = assess([event], self.catalog)
        enrichment = result.intelligence_enrichment
        result_event = enrichment.events[0]
        self.assertEqual(result_event.event_id, event.event_id)
        self.assertEqual(result_event.verdict, "unverified")
        refs = {r.reference_id: r for r in result_event.references}
        self.assertEqual(set(refs), {"SE-03", "T1566", "CAPEC-98"})
        self.assertTrue(all(r.status == "reference_found" for r in refs.values()))
        self.assertEqual(refs["T1566"].basis, "contextual_reference")
        self.assertEqual(refs["T1566"].evidence_fields, ["context.requested_action"])
        self.assertEqual(refs["T1566"].finding_codes, ["sensitive_request"])
        self.assertEqual(result_event.cve_assessment, "not_assessed_no_applicability_evidence")
        self.assertEqual(enrichment.catalog_state, "partial")
        status = next(s for s in enrichment.sources if s.source_id == "attack_enterprise")
        self.assertEqual(status.snapshot.version, "20.2")
        self.assertIn("MITRE Corporation", status.snapshot.license)
        self.assertEqual(len(status.snapshot.projection_sha256), 64)

    def test_weak_link_mail_failure_or_disclosure_do_not_infer_phishing(self):
        for body in (report("sms", {"links":["https://safe.example/"]}),
                     report("email", {"spf":"fail"}),
                     report("transaction", {"status":"completed"}, shared="otp"),
                     report("call")):
            self.assertEqual(assess([record(body)], self.catalog).intelligence_enrichment.events[0].references, [])
        refs = assess([record(report("web", {"url":"https://safe.example"}, action="share_credentials"))],
                      self.catalog).intelligence_enrichment.events[0].references
        self.assertEqual([r.reference_id for r in refs], ["SE-03"])
        refs = assess([record(report("notification", action="install_app"))], self.catalog).intelligence_enrichment.events[0].references
        self.assertEqual([r.reference_id for r in refs], ["SE-08"])

    def test_exact_synthetic_domain_and_sender_only(self):
        for body, identifier, field in (
            (report("web", {"url":"https://rental-demo.invalid/path"}), "DEMO-IOC-01", "source.url"),
            (report("email", {"sender_email":"test@support-demo.invalid"}), "DEMO-IOC-02", "source.sender_email"),
        ):
            event = assess([record(body)], self.catalog).intelligence_enrichment.events[0]
            self.assertEqual(event.indicator_check, "synthetic_match")
            self.assertEqual(len(event.references), 1)
            ref = event.references[0]
            self.assertEqual((ref.reference_id, ref.kind, ref.evidence_fields),
                             (identifier, "synthetic_indicator", [field]))
            self.assertEqual(ref.finding_codes, [])
        for url in ["https://sub.rental-demo.invalid", "https://rental-demo.invalid.example"]:
            event = assess([record(report("web", {"url":url}))], self.catalog).intelligence_enrichment.events[0]
            self.assertEqual(event.indicator_check, "no_exact_match")
            self.assertFalse(event.references)

    def test_stale_failed_and_missing_catalog_never_supply_reference_names(self):
        stale = read_catalog(self.path, clock=lambda: self.now + timedelta(hours=49))
        result = assess([record(report("call", action="share_otp"))], stale)
        refs = {r.source_id:r for r in result.intelligence_enrichment.events[0].references}
        self.assertEqual(refs["attack_enterprise"].status, "source_unavailable")
        self.assertIsNone(refs["attack_enterprise"].name)
        self.assertEqual(refs["social_engineering"].status, "reference_found")
        with Catalog(self.path, clock=lambda: self.now + timedelta(hours=1)) as c:
            self.assertFalse(c.refresh("attack_enterprise", live=True, loader=lambda _: b({})))
        failed = read_catalog(self.path, clock=lambda: self.now + timedelta(hours=1))
        self.assertEqual(failed.sources["attack_enterprise"].status, "refresh_failed")
        self.assertNotIn("attack_enterprise", failed.records)
        missing = Path(self.tmp.name)/"not-created"/"catalog.sqlite3"
        result = assess([record(report("call", action="share_otp"))], read_catalog(missing))
        self.assertFalse(missing.parent.exists())
        self.assertEqual(result.intelligence_enrichment.catalog_state, "not_provisioned")
        self.assertTrue(all(r.status == "source_unavailable" and r.name is None
                            for r in result.intelligence_enrichment.events[0].references))

    def test_corrupt_snapshot_and_unreadable_database_fail_degraded(self):
        with Catalog(self.path) as c, c.db:
            c.db.execute("UPDATE snapshots SET records='[]' WHERE source_id='capec'")
        partial = read_catalog(self.path)
        self.assertEqual(partial.sources["capec"].status, "invalid_snapshot")
        self.assertNotIn("capec", partial.records)
        bad = Path(self.tmp.name)/"invalid.sqlite"
        bad.write_text("not a database")
        result = assess([record(report("call", action="share_otp"))], read_catalog(bad))
        self.assertEqual(result.priority, "verify_first")
        self.assertEqual(result.intelligence_enrichment.catalog_state, "unavailable")

    def test_catalog_not_written_and_no_network_request(self):
        digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        with (patch("app.intelligence.ingestion.build_opener", side_effect=AssertionError("network")),
              patch("app.intelligence.catalog.fetch", side_effect=AssertionError("network"))):
            view = read_catalog(self.path)
            assess([record(report("call", action="share_otp"))], view)
        self.assertEqual(digest, hashlib.sha256(self.path.read_bytes()).hexdigest())
        with Catalog(self.path, read_only=True) as c:
            with self.assertRaises(sqlite3.OperationalError):
                c.db.execute("DELETE FROM snapshots")

    def test_no_change_to_core_assessment_and_legacy_snapshot(self):
        events = [record(json.loads(p.read_text())) for p in sorted((ROOT/"examples").glob("*.json"))]
        old = assess(events).model_dump()
        new = assess(events, self.catalog).model_dump()
        self.assertIsNone(old.pop("intelligence_enrichment"))
        self.assertIsNotNone(new.pop("intelligence_enrichment"))
        old.pop("attack_sense")
        new.pop("attack_sense")
        self.assertEqual(old, new)
        self.assertIsNone(InvestigationAssessment.model_validate(old).intelligence_enrichment)

    def test_api_persists_as_of_snapshot_and_retry_then_reassesses(self):
        db = Path(self.tmp.name)/"workspaces.sqlite3"
        with TestClient(create_app(db, intelligence_path=self.path)) as client:
            prefix = BASE+"/"+client.post(BASE).json()["workspace_id"]
            key = str(uuid4())
            body = {"submission_id":key,"event":report("call", action="share_otp")}
            res = client.post(prefix+"/events",json=body)
            self.assertEqual(res.status_code, 200, res.text)
            first = res.json()
            self.assertEqual(len(first["assessment"]["intelligence_enrichment"]["events"][0]["references"]), 3)
            self.assertEqual(client.get(prefix).json(), first)
            alert_before = client.get(prefix+"/alerts").json()
            # Simulate later failure: stored assessment is historical; retry is idempotent.
            with Catalog(self.path) as c:
                self.assertFalse(c.refresh("capec",live=True,loader=lambda _: b({})))
            self.assertEqual(client.post(prefix+"/events",json=body).json(), first)
            self.assertEqual(client.get(prefix+"/alerts").json(), alert_before)
            second = client.post(prefix+"/events",json={"submission_id":str(uuid4()),"event":report("transaction", {"status":"reported"})}).json()
            capec_ref = next(r for e in second["assessment"]["intelligence_enrichment"]["events"] for r in e["references"] if r["source_id"]=="capec")
            self.assertEqual(capec_ref["status"],"source_unavailable")
            self.assertEqual(second["assessment"]["priority"], first["assessment"]["priority"])
            self.assertEqual(second["incidents"],[])
            self.assertEqual(len(second["assessment"]["intelligence_enrichment"]["events"]), 2)
            local = client.post("/api/v1/events",json=report("email",action="share_credentials")).json()
            res = client.post("/api/v1/investigations/assess",json={"event_ids":[local["event_id"]]})
            self.assertEqual(res.status_code,200,res.text)
            self.assertEqual(len(res.json()["intelligence_enrichment"]["events"]),1)

    def test_request_cannot_inject_intelligence(self):
        with TestClient(create_app(Path(self.tmp.name)/"events.sqlite3",intelligence_path=self.path)) as client:
            prefix = BASE+"/"+client.post(BASE).json()["workspace_id"]
            data = report("call",action="share_otp")
            data["intelligence_enrichment"] = {"catalog_state":"ready"}
            self.assertEqual(client.post(prefix+"/events",json={"submission_id":str(uuid4()),"event":data}).status_code,422)
            self.assertEqual(client.get(prefix).json()["events"],[])
