"""Offline consistency validation for source metadata and fictional scenario seeds."""
import csv
import hashlib
import json
import re
from collections import Counter
from datetime import date
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"
def read(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))

def unique(items, key, pattern):
    ids = [item[key] for item in items]
    assert len(ids) == len(set(ids))
    assert all(re.fullmatch(pattern, item) for item in ids)
    return set(ids)

def validate():
    techniques = read("attack_techniques.json")
    patterns = read("attack_patterns.json")
    cves = read("vulnerability_examples.json")
    tech_ids = unique(techniques, "id", r"T[0-9]{4}(?:\.[0-9]{3})?")
    pattern_ids = unique(patterns, "id", r"CAPEC-[0-9]+")
    cve_ids = unique(cves, "id", r"CVE-[0-9]{4}-[0-9]{4,}")
    for t in techniques:
        assert t["source_kind"] == "official_stix_record"
        assert re.fullmatch(r"[0-9a-f]{40}", t["blob_sha"])
        assert t["source_record"].startswith("https://github.com/mitre/cti/blob/")
        assert t["source_url"].startswith("https://attack.mitre.org/techniques/")
        assert t["hints_origin"].startswith("project_authored")
    for p in patterns:
        assert p["source_url"].startswith("https://capec.mitre.org/data/definitions/")
        assert set(p["candidate_techniques"]) <= tech_ids
        assert p["mapping_origin"].startswith("project_authored")
    with (DATA / "kev_index.csv").open(encoding="utf-8", newline="") as f:
        kev = list(csv.DictReader(f))
    kev_ids = unique(kev, "cve_id", r"CVE-[0-9]{4}-[0-9]{4,}")
    meta = read("kev_provenance.json")
    assert len(kev_ids) == meta["count"]
    assert re.fullmatch(r"[0-9a-f]{40}", meta["blob_sha"])
    for row in kev:
        date.fromisoformat(row["date_added"])
    dates = {row["cve_id"]:row["date_added"] for row in kev}
    for c in cves:
        assert c["state"] == "PUBLISHED"
        assert c["id"] in kev_ids and c["kev_date_added"] == dates[c["id"]]
        assert c["products"] and re.fullmatch(r"[0-9a-f]{40}", c["blob_sha"])
        assert c["source_record"].startswith("https://github.com/CVEProject/cvelistV5/blob/")
    seeds = read("scenario_seeds.json")
    unique(seeds, "id", r"S[0-9]{3}")
    labels = Counter(s["label"] for s in seeds)
    assert set(labels) == {"simulated_fraud", "simulated_benign", "insufficient_evidence"}
    channels = {"web", "email", "sms", "call", "notification", "transaction"}
    for s in seeds:
        assert s["family"] and s["window"] and s["observations"]
        assert set(s["channels"]) <= channels and s["channels"]
        assert set(s["pattern_candidates"]) <= pattern_ids
        assert set(s["technique_candidates"]) <= tech_ids
        assert set(s["cve_candidates"]) <= cve_ids
        assert not s["cve_candidates"], "Seed fraud windows contain no confirmed product/version evidence"
        if s["label"] != "simulated_fraud":
            assert not s["pattern_candidates"] and not s["technique_candidates"]
    sources = read("training_source_registry.json")["sources"]
    source_ids = unique(sources, "id", r"[a-z0-9_]+")
    social = read("social_engineering_taxonomy.json")
    feature_ids = unique(social["feature_definitions"], "id", r"[a-z0-9_]+")
    assert len(feature_ids) == 15
    assert set(social["reference_ids"]) <= source_ids
    assert set(social["state_values"]) == {"observed", "observed_absent", "unknown"}
    assert all(f["observable_definition"] and f["benign_counterexample"] for f in social["feature_definitions"])
    assert set(social["context_fields"]["outcome_label"]) == {"confirmed_fraud", "confirmed_benign", "unresolved"}
    assert {"T1684", "T1684.001", "T1684.002", "T1598", "T1598.004", "T1657"} <= tech_ids
    assert {"CAPEC-415", "CAPEC-416", "CAPEC-417", "CAPEC-420", "CAPEC-421"} <= pattern_ids
    print(f"PASS: {len(feature_ids)} defensive social-engineering annotation definitions and source references")
    research = DATA / "research_sample"
    provenance = json.loads((research / "research_provenance.json").read_text(encoding="utf-8"))
    for kind, filename, label_column in [("url", "url_features.csv", "label_phishing"), ("sms", "sms_features.csv", "label_spam")]:
        path = research / filename
        assert hashlib.sha256(path.read_bytes()).hexdigest() == provenance[kind]["output_sha256"]
        with path.open(encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        assert len(rows) == provenance[kind]["output_rows"] == 1000
        assert Counter(r[label_column] for r in rows) == {"0":500,"1":500}
        for row in rows:
            assert re.fullmatch(r"g[0-9]+", row["group_id"])
            assert all(re.fullmatch(r"[0-9]+", value) for key,value in row.items() if key != "group_id")
    assert sum(provenance["url"]["source_label_counts"].values()) == 235795
    assert sum(provenance["url"]["accepted_label_counts"].values()) == 235785
    assert sum(provenance["sms"]["source_label_counts"].values()) == 5574
    print("PASS: 2,000 actual-source feature-only rows, label balance, archive provenance, output hashes and numeric-only columns")
    print(f"PASS: {len(tech_ids)} ATT&CK, {len(pattern_ids)} CAPEC, {len(cve_ids)} CVE examples, {len(kev_ids)} KEV IDs, {len(seeds)} synthetic seeds, {len(sources)} sources")
    print("Seed labels:", dict(labels))

if __name__ == "__main__":
    validate()
