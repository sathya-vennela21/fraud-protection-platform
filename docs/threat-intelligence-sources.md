# Threat-intelligence sources and ingestion policy

## What this change ingests

The only enabled source is a small, project-authored synthetic fixture set for
testing the pipeline. Its records include legitimate, suspicious, and unknown
labels across social-engineering signals, indicator reputation, and aggregate
fraud-incident shapes. Every record is marked `synthetic`; none describes a
real person, URL, threat, victim, or confirmed incident. The examples use
reserved `.example` hostnames and documentation IP ranges.

The pipeline is offline by design. It does not retrieve source feeds, resolve
indicators, open suspicious links, or follow redirects. Inputs are strict JSONL:
unexpected fields (including raw messages, phone numbers, emails, credentials,
and victim identifiers) fail validation. Indicator values are limited to
hostnames, IP addresses, and SHA-256 digests; URL paths, queries, and fragments
are not accepted. Identical normalized records are deduplicated while source
record IDs, dataset versions, collection times, publication times, and source
update times remain in provenance.

## Source inventory

The machine-readable registry is
[`backend/app/threat_intelligence/source_inventory.json`](../backend/app/threat_intelligence/source_inventory.json).
It records publisher, source type, approval status, dataset version or release
window, collection dates, label quality, license status, commercial-use status,
and review interval. Only an entry marked both `approved` and
`ingestion_enabled` can pass the ingestion guard.

| Candidate | Publisher / collection | Label quality and India relevance | License and commercial rights | Decision |
|---|---|---|---|---|
| Project synthetic fixtures, `project-synthetic-v1` | Authored in this repository on 2026-12-20; no external collection | Exact synthetic labels; good for contract tests, not predictive training | Project-authored fixture data; not a third-party dataset and does not imply a repo-wide commercial license | **Approved for local pipeline tests only** |
| [URLhaus](https://github.com/abusech/URLhaus) | abuse.ch / Spamhaus; live feed; collection/version window not captured | Community malware-distribution URL sharing platform; not a general fraud dataset and not India-specific | Public GitHub client repository reports no declared license; feed data terms and commercial rights were not verified | **Pending; no ingestion** |
| [PhishTank](https://www.phishtank.com/) | Community phishing feed; no snapshot collected | Community report/verification quality and label lifecycle need primary-source review; not India-specific | Dataset/API terms and commercial-use rights were not verified | **Pending; no ingestion** |
| [CERT-In](https://www.cert-in.org.in/) advisories | Indian Computer Emergency Response Team; no pages copied | Authoritative Indian security guidance, not a structured incident dataset; useful only as a high-level taxonomy reference | Publication-specific reuse/commercial terms were not verified | **Reference only; no ingestion** |
| [RBI](https://www.rbi.org.in/) fraud-awareness material | Reserve Bank of India; no pages copied | India-relevant public awareness guidance, not confirmed incident records | Publication-specific reuse/commercial terms were not verified | **Reference only; no ingestion** |
| NCRB statistics on [data.gov.in](https://www.data.gov.in/) | Specific resource ID/release and collection period not identified | Potentially authoritative aggregated Indian cybercrime statistics; aggregate counts cannot confirm individual incidents | GODL-India applicability must be verified on the exact dataset/resource; no commercial-use decision made | **Pending; no ingestion** |
| [PaySim GitHub mirror](https://github.com/BBQtime/Synthetic-Financial-Datasets-For-Fraud-Detection) | Third-party mirror describes Kaggle / PaySim synthetic mobile-money data; release period not verified | Synthetic simulator labels, not actual incidents; non-India context | Repository presence does not establish dataset licensing; commercial rights not verified | **Pending; no ingestion** |
| [CyberCrime-TOI GitHub mirror](https://github.com/tohidarehman/CyberCrime-TOI) | Third-party repository claims news articles dated 2001-08-10 to 2026-05-08; not independently verified | News reports are unverified reports, not confirmed incident truth; deduplication/corrections and victim-data handling unknown | Article and collection rights unclear; commercial rights not verified | **Rejected; no ingestion** |

Review date: **2026-12-20**. Candidate status is intentionally conservative:
the source pages could not be reached in this environment, and public GitHub
mirrors do not substitute for the original publisher's license or dataset
documentation. The inventory records that uncertainty instead of guessing.

## Safe use and evidence semantics

- `synthetic` is never equivalent to a real incident, verified indicator, or
  confirmed victim report.
- `reported_unverified` must remain a report, not a fact; preserve the
  originating publisher and its original publication/collection timestamps.
- `corroborated` requires independent source provenance, not duplicate rows
  from the same feed.
- `officially_confirmed` is accepted only from an explicitly approved
  government dataset with an `official_record` confidence basis.
- Confidence is source evidence metadata, not a probability that an indicator
  is malicious. Do not rank, block, attribute, or contact an indicator from
  this package.
- Social-engineering intelligence is limited to high-level behavior tags
  (for example, urgency, authority impersonation, or requests for OTPs).
  Operational scam scripts, leaked credentials, and personal victim data are
  out of scope.

## Commands and scheduled review

From `backend/`:

```sh
python -m app.threat_intelligence.cli ingest \
  --input app/threat_intelligence/fixtures/synthetic_records.jsonl \
  --output /tmp/threat-intelligence.jsonl
python -m app.threat_intelligence.cli check-freshness
python -m unittest tests.test_threat_intelligence -v
```

The weekly GitHub Actions job checks the age of each inventory review and runs
the offline contract tests. It makes no network requests and does not claim
that a live feed was refreshed. Before any external source is enabled, verify
the original publisher, exact snapshot/version and collection period, label
definitions/quality, privacy handling, dataset-specific license, and
commercial-use rights; update the inventory and add a source-specific parser
and tests in the same reviewed change.
