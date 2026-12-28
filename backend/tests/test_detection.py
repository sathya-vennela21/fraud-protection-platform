"""Detector acceptance: fictional metadata only, no inference from unavailable content."""
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import create_app
from app.models.event import EventSubmission
from app.models.investigation import InvestigationAssessment
from app.services.detection import detect
from app.services.investigation import assess
from app.services.normalisation import normalise

ROOT = Path(__file__).resolve().parents[2]
BASE = "/api/v1/demo/workspaces"


def event(source, context=None, **extra):
    return normalise(EventSubmission.model_validate({
        "source": source, "context": context or {},
        "occurred_at": "2026-12-20T10:00:00+05:30",
        "collection_method": "synthetic_fixture", "consent_to_store": True, **extra,
    }))


class DetectionTests(unittest.TestCase):
    def test_url_structural_review_paths_and_no_secret_values(self):
        report = event({"channel": "web", "url": "http://192.0.2.10:8080/path?token=FICTIONALSECRET"})
        result = detect(report)
        self.assertEqual(result.priority, "review")
        self.assertEqual({f.code for f in result.findings},
                         {"cleartext_url", "literal_ip_url", "nondefault_url_port"})
        self.assertTrue(all(f.evidence_fields == ["source.url"] and f.basis == "derived_from_report"
                            for f in result.findings))
        self.assertNotIn("FICTIONALSECRET", result.model_dump_json())
        self.assertNotIn("192.0.2.10", result.model_dump_json())
        # New structural cues are not linked or routed to the old alert policy.
        old = assess([report])
        self.assertEqual(old.priority, "insufficient_evidence")
        self.assertFalse(old.signals or old.candidate_links)
        self.assertEqual(old.detection_results, [result])

    def test_normal_https_and_explicit_default_port_not_flagged(self):
        report = event({"channel": "web", "url": "https://example.invalid:443"})
        result = detect(report)
        self.assertEqual(result.priority, "insufficient_evidence")
        self.assertFalse(result.findings)
        self.assertIn("Network observations (not supplied)", result.not_assessed)
        self.assertEqual(result.verdict, "unverified")

    def test_idn_is_review_not_impersonation_verdict(self):
        result = detect(event({"channel": "web", "url": "https://bücher.example"}))
        self.assertEqual([f.code for f in result.findings], ["idn_encoded_url"])
        self.assertEqual(result.priority, "review")
        self.assertEqual(result.verdict, "unverified")

    def test_sms_multiple_links_and_sensitive_request(self):
        result = detect(event({"channel": "sms", "sender_id": "FICTIONAL",
                               "links": ["https://example.invalid", "http://example.invalid"]},
                              {"requested_action": "share_otp"}))
        by_code = {f.code: f for f in result.findings}
        self.assertEqual(result.priority, "verify_first")
        self.assertEqual(by_code["sensitive_request"].evidence_fields, ["context.requested_action"])
        self.assertEqual(by_code["reported_link"].evidence_fields, ["source.links[0]", "source.links[1]"])
        self.assertEqual(by_code["cleartext_url"].evidence_fields, ["source.links[1]"])
        self.assertIn("Message body and psychological language cues (not collected)", result.not_assessed)

    def test_mail_auth_only_reported_failed_fields(self):
        result = detect(event({"channel": "email", "sender_email": "sender@example.invalid",
                               "reply_to": "help@other.example", "spf": "softfail",
                               "dkim": "pass", "dmarc": "fail"}))
        by_code = {f.code: f for f in result.findings}
        self.assertEqual(by_code["mail_auth_anomaly"].evidence_fields, ["source.spf", "source.dmarc"])
        self.assertEqual(by_code["reply_domain_mismatch"].evidence_fields, ["source.sender_email", "source.reply_to"])
        self.assertEqual(result.priority, "review")
        self.assertNotIn("sender@example.invalid", result.model_dump_json())
        normal = detect(event({"channel": "email", "spf": "pass", "dkim": "pass", "dmarc": "pass"}))
        self.assertFalse(normal.findings)

    def test_call_reported_disclosure_and_unknown_not_inferred(self):
        report = event({"channel": "call", "caller_number": "+12025550101"},
                       {"requested_action": "share_credentials", "sensitive_info_shared": "otp"})
        result = detect(report)
        self.assertEqual(result.priority, "protect_now")
        self.assertEqual([f.code for f in result.findings], ["sensitive_request", "reported_disclosure"])
        self.assertIn("Call audio, transcript and caller identity (not verified)", result.not_assessed)
        unknown = detect(event({"channel": "call"}, {"sanitised_summary": "Fictional unverified text mentioning OTP."}))
        self.assertFalse(unknown.findings)
        self.assertIn("Sensitive information disclosure (unknown)", unknown.not_assessed)

    def test_notification_and_payment_are_not_disclosure_or_loss(self):
        notice = detect(event({"channel": "notification", "package_name": "example.demo",
                               "link": "https://rental.example"}))
        tx = detect(event({"channel": "transaction", "merchant": "Fictional merchant", "status": "completed"},
                          {"requested_action": "make_payment"}))
        self.assertEqual(notice.priority, "insufficient_evidence")
        self.assertEqual(tx.priority, "insufficient_evidence")
        self.assertEqual([f.code for f in tx.findings], ["reported_payment_request", "reported_transaction_status"])
        self.assertIn("Bank/provider confirmation", tx.not_assessed)
        install = detect(event({"channel": "notification", "package_name": "example.demo"},
                               {"requested_action": "install_app"}))
        self.assertEqual(install.priority, "review")
        self.assertEqual(install.findings[0].code, "reported_install_request")

    def test_deterministic_and_original_record_unchanged(self):
        report = event({"channel": "web", "url": "http://example.invalid:8080"})
        original = report.model_dump_json()
        self.assertEqual(detect(report), detect(report))
        self.assertEqual(assess([report]).detection_results, [detect(report)])
        self.assertEqual(report.model_dump_json(), original)

    def test_manual_and_client_generated_findings_are_not_accepted(self):
        report = event({"channel": "call"}, collection_method="manual_report")
        with self.assertRaises(ValueError):
            detect(report)
        with self.assertRaises(ValueError):
            EventSubmission.model_validate({
                "source": {"channel": "call"}, "occurred_at": "2026-12-20T10:00:00+05:30",
                "collection_method": "synthetic_fixture", "consent_to_store": True,
                "detection_results": [],
            })

    def test_old_snapshot_without_results_remains_readable(self):
        report = event({"channel": "web", "url": "https://example.invalid"})
        prior = assess([report]).model_dump()
        prior.pop("detection_results")
        self.assertEqual(InvestigationAssessment.model_validate(prior).detection_results, [])

    def test_live_workflow_persists_six_results_and_preserves_alert_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"events.sqlite3"
            with TestClient(create_app(path)) as client:
                prefix = BASE+"/"+client.post(BASE).json()["workspace_id"]
                first = None
                for ch in ("web", "email", "call", "sms", "notification", "transaction"):
                    body = {"submission_id": str(uuid4()),
                            "event": json.loads(next((ROOT/"examples").glob(f"*-{ch}.json")).read_text())}
                    response = client.post(prefix+"/events", json=body)
                    self.assertEqual(response.status_code, 200, response.text)
                    snapshot = response.json()
                    self.assertEqual(len(snapshot["assessment"]["detection_results"]), len(snapshot["events"]))
                    self.assertEqual(client.post(prefix+"/events", json=body).json(), snapshot)
                    if first is None:
                        first = snapshot["events"][0]
                self.assertEqual(len(snapshot["assessment"]["candidate_links"]), 7)
                self.assertEqual(len(snapshot["incidents"]), 1)
                detections = {d["event_id"]: d for d in snapshot["assessment"]["detection_results"]}
                self.assertEqual(set(detections), {e["event_id"] for e in snapshot["events"]})
                self.assertEqual(snapshot["events"][0], first)
                tx = next(e for e in snapshot["events"] if e["event_type"] == "transaction")
                self.assertEqual(detections[tx["event_id"]]["priority"], "protect_now")
                self.assertIn(tx["event_id"], snapshot["assessment"]["unlinked_event_ids"])
                self.assertEqual(snapshot["assessment"]["priority"], "protect_now")
                feed = client.get(prefix+"/alerts").json()
                self.assertTrue(any(a["code"] == "reported_disclosure" for a in feed["alerts"]))
                self.assertTrue(all(a["code"] in {"reported_disclosure", "sensitive_request",
                                                 "mail_auth_anomaly", "candidate_match"} for a in feed["alerts"]))
            with TestClient(create_app(path)) as client:
                self.assertEqual(client.get(prefix).json(), snapshot)


if __name__ == "__main__":
    unittest.main()
