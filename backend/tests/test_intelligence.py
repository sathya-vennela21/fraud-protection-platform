"""No external network: generated publisher-shaped fixtures and refresh regressions."""
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from app.intelligence.catalog import Catalog, encode
from app.intelligence.ingestion import RejectedFeed, fetch, project
from app.intelligence.sources import BY_ID, SOURCES

NOW = datetime(2026, 12, 29, 0, 0, tzinfo=UTC)


def kev(size=1000, version="2026.12.28"):
    rows = [{"cveID": f"CVE-2000-{i:04d}", "vendorProject": "Test vendor",
             "product": "Test product", "vulnerabilityName": "Test vulnerability",
             "dateAdded": "2026-12-28", "shortDescription": "Unpersisted field",
             "notes": "https://example.invalid/do-not-follow"} for i in range(size)]
    return {"catalogVersion": version, "dateReleased": "2026-12-28T10:00:00Z",
            "count": len(rows), "vulnerabilities": rows}


def attack(source):
    domain = source.id.replace("attack_", "") + "-attack"
    elements = [{"type": "x-mitre-collection", "x_mitre_version": "20.2",
                 "modified": "2026-12-23T00:00:00Z"}]
    for i in range(source.min_records + 1):
        elements.append({"type": "attack-pattern", "name": "Test technique",
                         "x_mitre_domains": [domain], "modified": "2026-12-23T00:00:00Z",
                         "external_references": [{"source_name": "mitre-attack", "external_id": f"T{i:04d}"}],
                         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
                         "description": "Unpersisted description", "revoked": i == source.min_records})
    return {"type": "bundle", "objects": elements}


def capec(size=400):
    elements = "".join(f'<Attack_Pattern ID="{i+1}" Name="Test pattern" Status="Stable" Abstraction="Standard"><Description>Unpersisted text</Description></Attack_Pattern>' for i in range(size))
    return ('<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3" Version="3.9" Date="2023-01-24"><Attack_Patterns>'
            + elements + '<Attack_Pattern ID="99999" Name="Old pattern" Status="Deprecated" Abstraction="Standard"/>'
            '</Attack_Patterns></Attack_Pattern_Catalog>').encode()


def b(data):
    return json.dumps(data).encode()


class IntelligenceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "catalog.sqlite3"
        self.now = NOW
        self.catalog = Catalog(self.path, clock=lambda: self.now)

    def tearDown(self):
        self.catalog.__exit__()
        self.temp.cleanup()

    def seed_kev(self):
        self.assertTrue(self.catalog.refresh("cisa_kev", live=True, loader=lambda s: b(kev())))

    def test_local_sources_no_network_and_review_date(self):
        with patch("app.intelligence.ingestion.build_opener", side_effect=AssertionError("network")):
            for source in SOURCES:
                if source.url is None:
                    self.assertTrue(self.catalog.refresh(source.id))
        lookup = self.catalog.lookup("social_engineering", "SE-03")
        self.assertEqual(lookup["status"], "reference_found")
        self.assertEqual(lookup["source"]["mode"], "curated_reference")
        self.now += timedelta(days=91)
        self.assertTrue(self.catalog.refresh("social_engineering"))
        self.assertEqual(self.catalog.status("social_engineering")["status"], "stale")

    def test_synthetic_not_returned_without_opt_in(self):
        for sid, identifier in [("demo_indicators", "DEMO-IOC-01"), ("demo_incidents", "DEMO-SC-01")]:
            self.assertTrue(self.catalog.refresh(sid))
            self.assertIsNone(self.catalog.lookup(sid, identifier)["record"])
            result = self.catalog.lookup(sid, identifier, allow_synthetic=True)
            self.assertEqual(result["source"]["mode"], "synthetic")
            self.assertEqual(result["status"], "reference_found")

    def test_live_opt_in_and_fixed_endpoints(self):
        with self.assertRaises(ValueError):
            self.catalog.refresh("cisa_kev")
        with self.assertRaises(RejectedFeed):
            fetch(BY_ID["demo_incidents"])
        from dataclasses import replace
        with self.assertRaises(RejectedFeed):
            fetch(replace(BY_ID["cisa_kev"], url="https://example.invalid"))
        self.assertEqual(self.catalog.status("cisa_kev")["status"], "missing")

    def test_kev_projection_and_persistence(self):
        self.seed_kev()
        with Catalog(self.path, clock=lambda: self.now) as other:
            result = other.lookup("cisa_kev", "CVE-2000-0000")
            self.assertEqual(result["status"], "reference_found")
            self.assertEqual(result["record"]["attributes"]["known_exploited"], True)
            self.assertEqual(result["source"]["snapshot"]["record_count"], 1000)
            self.assertEqual(len(result["source"]["snapshot"]["payload_sha256"]), 64)
            self.assertIn("CC0", result["source"]["snapshot"]["license"])
            self.assertNotIn("do-not-follow", encode(result))
            self.assertNotIn("Unpersisted", encode(result))
            self.assertEqual(other.lookup("cisa_kev", "CVE-2026-99999")["status"], "no_reference_found")

    def test_attack_domains_and_revoked_filter(self):
        for sid in ("attack_enterprise", "attack_mobile"):
            source = BY_ID[sid]
            self.assertTrue(self.catalog.refresh(sid, live=True, loader=lambda s: b(attack(s))))
            result = self.catalog.lookup(sid, "T0000")
            self.assertEqual(result["record"]["attributes"]["domain"], sid.replace("attack_", "") + "-attack")
            self.assertEqual(result["source"]["snapshot"]["record_count"], source.min_records)
            self.assertEqual(result["source"]["snapshot"]["version"], "20.2")
            self.assertIn("MITRE Corporation", result["source"]["snapshot"]["license"])
            self.assertNotIn("Unpersisted", encode(result))

    def test_capec_projection_and_deprecated_filter(self):
        self.assertTrue(self.catalog.refresh("capec", live=True, loader=lambda s: capec()))
        self.assertEqual(self.catalog.lookup("capec", "CAPEC-1")["status"], "reference_found")
        self.assertEqual(self.catalog.lookup("capec", "CAPEC-99999")["status"], "no_reference_found")
        self.assertEqual(self.catalog.status("capec")["snapshot"]["record_count"], 400)

    def test_invalid_feeds_and_last_good_snapshot(self):
        self.seed_kev()
        old = self.catalog.status("cisa_kev")["snapshot"]
        self.now += timedelta(hours=1)
        bad = kev()
        bad["count"] += 1
        duplicate = kev()
        duplicate["vulnerabilities"][1]["cveID"] = duplicate["vulnerabilities"][0]["cveID"]
        for raw in (b(bad), b(duplicate), b(kev(10)), b"not JSON", b""):
            self.assertFalse(self.catalog.refresh("cisa_kev", live=True, loader=lambda s: raw))
            status = self.catalog.status("cisa_kev")
            self.assertEqual(status["status"], "refresh_failed")
            self.assertEqual(status["snapshot"], old)
            self.assertIsNone(self.catalog.lookup("cisa_kev", "CVE-2000-0000")["record"])
        self.assertTrue(self.catalog.refresh("cisa_kev", live=True, loader=lambda s: b(kev())))
        self.assertEqual(self.catalog.status("cisa_kev")["status"], "current")

    def test_no_dtd_or_malformed_xml(self):
        for raw in (b"<!DOCTYPE x [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><x>&x;</x>", b"<broken>"):
            self.assertFalse(self.catalog.refresh("capec", live=True, loader=lambda s: raw))
            self.assertEqual(self.catalog.status("capec")["status"], "refresh_failed")

    def test_too_large_rejected_before_parse(self):
        from dataclasses import replace
        with self.assertRaises(RejectedFeed):
            project(replace(BY_ID["capec"], max_bytes=4), b"<xml/>")

    def test_source_age_and_lookup_fail_closed(self):
        self.seed_kev()
        self.now += timedelta(hours=49)
        self.assertEqual(self.catalog.status("cisa_kev")["status"], "stale")
        self.assertIsNone(self.catalog.lookup("cisa_kev", "CVE-2000-0000")["record"])

    def test_regression_and_large_drop_require_review(self):
        self.assertTrue(self.catalog.refresh("cisa_kev", live=True, loader=lambda s: b(kev(1500))))
        self.now += timedelta(hours=1)
        self.assertFalse(self.catalog.refresh("cisa_kev", live=True, loader=lambda s: b(kev(1000))))
        old = kev(1500)
        old["dateReleased"] = "2026-12-20T00:00:00Z"
        self.assertFalse(self.catalog.refresh("cisa_kev", live=True, loader=lambda s: b(old)))
        self.assertEqual(self.catalog.status("cisa_kev")["snapshot"]["record_count"], 1500)

    def test_checksum_detects_snapshot_change(self):
        self.seed_kev()
        with self.catalog.db:
            self.catalog.db.execute("UPDATE snapshots SET records='[]' WHERE source_id='cisa_kev'")
        self.assertEqual(self.catalog.status("cisa_kev")["status"], "invalid_snapshot")
        self.assertIsNone(self.catalog.lookup("cisa_kev", "CVE-2000-0000")["record"])

    def test_network_failure_is_visible_and_independent(self):
        self.seed_kev()
        self.now += timedelta(hours=1)
        def broken(_):
            raise OSError("private error message")
        self.assertFalse(self.catalog.refresh("cisa_kev", live=True, loader=broken))
        self.assertTrue(self.catalog.refresh("social_engineering"))
        inventory = self.catalog.inventory()
        self.assertNotIn("private error message", encode(inventory))
        self.assertIn("live_indicators", [x["id"] for x in inventory["disabled"]])
        self.assertEqual(self.catalog.status("cisa_kev")["last_attempt"]["error"], "OSError")


if __name__ == "__main__":
    unittest.main()
