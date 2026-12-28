"""Reviewed source policy. Only fixed, public publisher endpoints are eligible."""
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MIB = 1024 * 1024


@dataclass(frozen=True)
class Source:
    id: str
    kind: str
    publisher: str
    url: str | None
    terms_url: str | None
    license_file: str | None
    min_records: int
    max_bytes: int
    max_age_hours: int
    mode: str = "official_reference"
    note: str = ""

    def license_text(self) -> str:
        if self.license_file:
            return (ROOT / "licenses" / self.license_file).read_text(encoding="utf-8")
        return "Project-authored demonstration/reference material; not external evidence."


ATTACK_BASE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
ATTACK_TERMS = "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"
SOURCES = (
    Source("cisa_kev", "known_exploited_vulnerability", "CISA",
           "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
           "https://github.com/cisagov/kev-data/blob/develop/LICENSE", "kev.txt",
           1000, 8 * MIB, 48, note="KEV subset, not the entire CVE list; no exploit applicability inference."),
    Source("attack_enterprise", "technique", "MITRE ATT&CK",
           ATTACK_BASE + "enterprise-attack/enterprise-attack.json", ATTACK_TERMS, "attack.txt",
           400, 96 * MIB, 48),
    Source("attack_mobile", "technique", "MITRE ATT&CK",
           ATTACK_BASE + "mobile-attack/mobile-attack.json", ATTACK_TERMS, "attack.txt",
           50, 32 * MIB, 48),
    Source("capec", "attack_pattern", "MITRE CAPEC",
           "https://capec.mitre.org/data/xml/capec_latest.xml",
           "https://capec.mitre.org/about/termsofuse.html", "capec.txt",
           400, 16 * MIB, 48),
    Source("social_engineering", "social_engineering_cue", "Project",
           None, None, None, 8, MIB, 24 * 90, "curated_reference",
           "Defensive cue definitions only, not an observed event or verified fraud label."),
    Source("demo_indicators", "indicator", "Project",
           None, None, None, 2, MIB, 24 * 90, "synthetic",
           "Reserved .invalid domains only; never real reputation."),
    Source("demo_incidents", "fraud_scenario", "Project",
           None, None, None, 3, MIB, 24 * 90, "synthetic",
           "Fictional scenario outlines; not real fraud incidents or evaluation labels."),
)
BY_ID = {source.id: source for source in SOURCES}
DISABLED = (
    {"id": "full_cve", "kind": "vulnerability", "reason": "Full CVE feed, affected-version parsing and incremental scale not implemented; KEV is a subset."},
    {"id": "live_indicators", "kind": "indicator", "reason": "Require approved redistribution/commercial terms, revocation and expiry, provenance and false-positive review."},
    {"id": "real_fraud_incidents", "kind": "fraud_incident", "reason": "Require authorized, de-identified, independently adjudicated incident data and outcome provenance."},
    {"id": "external_social_engineering_corpus", "kind": "social_engineering", "reason": "Require rights, consent, language coverage, de-identification and label review; no raw communications."},
)
