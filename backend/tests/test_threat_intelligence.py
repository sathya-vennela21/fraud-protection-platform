"""Offline source-policy and normalization tests; fixtures are synthetic only."""
import json
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path

from app.threat_intelligence.freshness import stale_sources
from app.threat_intelligence.ingest import ingest_jsonl
from app.threat_intelligence.models import IntakeRecord
from app.threat_intelligence.normalize import normalize_record
from app.threat_intelligence.registry import DEFAULT_INVENTORY, load_sources


FIXTURE = Path(__file__).resolve().parents[1] / "app" / "threat_intelligence" / "fixtures" / "synthetic_records.jsonl"


class ThreatIntelligenceTests(unittest.TestCase):
    def test_synthetic_fixture_preserves_provenance_and_label_distinctions(self):
        records = ingest_jsonl(FIXTURE, datetime(2026, 12, 20, tzinfo=timezone.utc))
        self.assertEqual(len(records), 4)
        self.assertTrue(all(record.evidence_status == "synthetic" for record in records))
        self.assertTrue(all(record.provenance[0].dataset_version == "project-synthetic-v1" for record in records))
        labels = {(record.record_type, record.label) for record in records}
        self.assertIn(("social_engineering", "legitimate"), labels)
        self.assertIn(("social_engineering", "suspicious"), labels)
        self.assertIn(("indicator_reputation", "suspicious"), labels)
        self.assertIn(("fraud_incident", "unknown"), labels)
        self.assertTrue(all(record.provenance[0].collected_at.tzinfo for record in records))

    def test_rejects_unapproved_sources_and_fields_containing_personal_or_raw_data(self):
        rows = [
            {"source_id": "abusech.urlhaus", "source_record_id": "x"},
            {"source_id": "project.synthetic.v1", "source_record_id": "x", "phone": "+919999999999"},
            {"source_id": "project.synthetic.v1", "source_record_id": "x", "message": "raw message"},
        ]
        for row in rows:
            with self.subTest(row=row), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "records.jsonl"
                path.write_text(json.dumps(row) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    ingest_jsonl(path)

    def test_rejects_urls_in_place_of_hostname_only_indicators(self):
        with self.assertRaises(ValueError):
            IntakeRecord.model_validate({
                "source_id": "project.synthetic.v1",
                "source_record_id": "x",
                "record_type": "indicator_reputation",
                "label": "suspicious",
                "evidence_status": "synthetic",
                "confidence": 0.5,
                "confidence_basis": "synthetic_test_value",
                "indicators": [{"kind": "domain", "value": "https://bad.example/path?sample=discard"}],
            })

    def test_synthetic_sources_cannot_claim_real_confirmation(self):
        source = load_sources()["project.synthetic.v1"]
        row = IntakeRecord(
            source_id=source.source_id,
            source_record_id="false-confirmation",
            record_type="fraud_incident",
            label="suspicious",
            evidence_status="officially_confirmed",
            confidence=1.0,
            confidence_basis="official_record",
        )
        with self.assertRaisesRegex(ValueError, "must remain labeled synthetic"):
            normalize_record(row, source, datetime.now(timezone.utc))

    def test_deduplicates_records_without_dropping_provenance(self):
        row = FIXTURE.read_text(encoding="utf-8").splitlines()[0]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "records.jsonl"
            path.write_text(row + "\n" + row + "\n", encoding="utf-8")
            records = ingest_jsonl(path, datetime(2026, 12, 20, tzinfo=timezone.utc))
        self.assertEqual(len(records), 1)
        self.assertEqual(len(records[0].provenance), 1)
        self.assertEqual(records[0].provenance[0].source_record_id, "demo-legitimate-notice")

    def test_source_review_freshness_is_enforced_by_schedule(self):
        sources = load_sources()
        self.assertEqual(stale_sources(sources, date(2026, 12, 20)), [])
        self.assertIn("project.synthetic.v1", stale_sources(sources, date(2027, 6, 20)))

    def test_inventory_never_allows_unverified_commercial_rights_to_be_approved(self):
        raw = json.loads(DEFAULT_INVENTORY.read_text(encoding="utf-8"))
        raw["sources"][1]["approval_status"] = "approved"
        raw["sources"][1]["ingestion_enabled"] = True
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "inventory.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Unverified license"):
                load_sources(path)


if __name__ == "__main__":
    unittest.main()
