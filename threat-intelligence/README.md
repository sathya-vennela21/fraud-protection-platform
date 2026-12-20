# Attack intelligence — reference data foundation

A separate offline research workstream, not a change to the Day 1 Unified Event Model. No detection engine, automatic enrichment, production training, or model weights are included.

## Dataset inventory (retrieved/reviewed 2026-12-20)

| File | Rows | Provenance |
|---|---:|---|
| data/attack_techniques.json | 18 | MITRE ATT&CK® STIX records (enterprise/mobile); exact source object links, blob hashes and source versions |
| data/attack_patterns.json | 15 | CAPEC 3.9 official identifier/name/abstraction references |
| data/vulnerability_examples.json | 3 | Published CVE List V5 records, with CISA KEV dates, source blob hashes and affected product names |
| data/kev_index.csv | 1,861 | Full CISA KEV identifier/date projection of 2026.12.18 snapshot; source blob in kev_provenance.json |
| data/scenario_seeds.json | 15 | Project-authored fictional scenario windows: 7 simulated fraud, 5 simulated benign, 3 insufficient evidence |
| data/training_source_registry.json | 18 | Official source inventory and acquisition status |
| data/social_engineering_taxonomy.json | 15 | Project-authored observable behavioral feature definitions with benign counterexamples; no raw scripts |
| data/research_sample/url_features.csv | 1,000 | Balanced feature-only sample, 500 phishing and 500 legitimate URLs from downloaded UCI archive |
| data/research_sample/sms_features.csv | 1,000 | Balanced feature-only sample, 500 spam and 500 ham SMS from downloaded UCI archive |
| data/research_sample/research_provenance.json | — | Actual source counts, excluded records, archive/output SHA-256 and label mappings |

Source metadata is factual; project-authored signal hints and candidate pattern/technique relationships are **not** official MITRE mappings. No full procedure examples, exploit payloads, raw personal data or live malicious URLs are bundled. No official dataset is claimed to be complete except the dated KEV ID/date projection. The selected CVE records are illustrative vulnerability context, not evidence that our rental scenario exploits those CVEs.

MITRE ATT&CK® and CAPEC™ are The MITRE Corporation's knowledge bases; CVE is managed by the CVE Program. No affiliation or endorsement is implied. The official terms and attribution requirements are linked in the source registry. Preserve source notices and license text when importing or redistributing full upstream datasets; this seed contains factual identifiers/names and project-authored mappings rather than redistributed descriptions. CISA KEV source and mirror: https://github.com/cisagov/kev-data.

## Actual labeled research data preparation

Both public UCI CC BY 4.0 archives were downloaded from the official research repository and parsed offline. The original URL dataset contained 134,850 legitimate and 100,945 phishing records; 10 phishing entries failed the local origin parser and were excluded, leaving 235,785 usable origin-feature rows. The SMS archive contained 4,827 ham and 747 spam messages. We processed all 5,574 rows. The two committed feature files are reproducible balanced 1,000-row samples, not full datasets or realistic fraud prevalence. No raw website URL, phone number, message, credential, or contact identifier is retained in the committed feature files. Opaque group IDs encode exact normalized host/template equality only and **must be excluded as predictors**.

URL features use only the scheme/host/port structure, so they do not require visiting a site or retaining paths/query strings. SMS features are simple offline counts/flags; Day 1 does not collect SMS text, so authorized feature extraction would need a later consented integration. These datasets are historical and cannot benchmark current multichannel fraud detection.

To recreate the sample, download the two official ZIP archives linked in the registry into a private directory (outside Git), then run:

```bash
python threat-intelligence/prepare_research.py --url-zip /private/phiusiil.zip --sms-zip /private/sms.zip --output-dir /private/research-sample
```

Use `--per-class 0` to prepare all parseable rows offline. Keep full corpora, derived full datasets, trained model artifacts and private raw records outside Git. Use the source attribution in the registry for CC BY 4.0. The sample is for feature-contract testing and exploratory development only, not a validated training/evaluation split.

## How to use the data

1. Normalize user-consented events, retaining provenance and timestamps; feature extraction must respect actual source visibility. An absent observation is **unknown**, not a negative.
2. Build event/window features from observation sequences and entity matches (same reported phone/domain, time gap, requested action, reported information-type disclosure, independently verified context). Never require real OTPs or passwords.
3. Use the catalog as a retrieval/knowledge layer. ATT&CK and CAPEC candidate IDs are explainable labels; they do not constitute ground truth, and enterprise technique/platform scope must be checked. CVE lookup requires applicable software product/version evidence from a trusted advisory; KEV only identifies exploitation somewhere in the wild.
4. Train single-channel supervised classifiers on separately licensed, labeled data (the prepared URL and SMS research datasets). Use only features available before the prediction cutoff. SMS spam is not equivalent to smishing/fraud. Keep actual live URLs and unredacted text outside Git; never fetch or execute suspicious URLs to generate features.
5. Build multichannel scenario windows with independently adjudicated positive, benign and unknown outcomes. The 15 fictional seeds test schema and desired decisions only, not model accuracy. Multiple windows in the same family must stay within a single split. Hold out complete incidents/campaigns/domain groups and later time periods. Avoid deriving both labels and features from the same indicator lookup; evaluate independently confirmed fraud, benign lookalikes and incomplete reports.
6. Start with a transparent rules baseline and a calibrated classifier; evaluate per-channel precision, recall, PR-AUC, false alerts on benign windows, calibration and abstention. Retrieval can explain candidate mappings using sources. Don't fine-tune an LLM on this tiny seed or claim automatic protection.

## Social-engineering intelligence (separate research layer)

The 20.1 ATT&CK records now include the Social Engineering, Impersonation, Email Spoofing, Phishing for Information and Financial Theft families. Scope matters: a call asking for information is not necessarily an initial-access technique, and a suspicious consumer event does not prove enterprise ATT&CK attribution. CAPEC 3.9 includes direct behavior, perception, authority, and phone-pretext references; draft status is retained where applicable.

The annotation taxonomy defines observable evidence of claimed identity, verification mismatch, urgency, coercion, reward, secrecy, trust claims, sensitive requests, remote access, unexpected payment, links/QR, mail authentication, cross-channel entity correlation, unexpected prompts and independently verified context. These are *features*, not fraud verdicts. Missing evidence is unknown. Requested secret types may be stored, never the values. Record event and observation times and source provenance. Email/IP/port only when available from authorized telemetry: a phone number or SMS sender ID does not reveal a remote IP or establish identity.

### Missing training data, in priority order

1. Recent consented, independently adjudicated Indian multichannel timelines including genuine booking/payment/support events and unresolved cases. Preserve language, channel, phase, evidence and time cutoff; group by incident/campaign and use held-out recent periods. Start with English, Hindi, Telugu and code-mixed/regional representations. Never infer risk from language, accent, age or personality.
2. Labeled intent/behavior snippets covering legitimate and suspicious communications. The 2026 ICFD-31k synthetic English/Hinglish call corpus is a candidate for defensive research; its data terms explicitly require written permission for commercial deployment. DIDECO (2026), SpaPhish and Smishing-Dataset-IMC25 are candidates only; verify data-specific licensing, privacy, collection method and temporal coverage before acquiring. No examples from those datasets have been downloaded or committed.
3. Time-stamped permitted reputation, domain registration, sender authentication, and provider-confirmed outcomes; classify indicator quality, first/last seen and expiry. A lookup miss is not a benign label. Never request unknown remote IP/port for phone or SMS.
4. Weekly human review of I4C, RBI, CERT-In and consumer advisories. Advisory summaries are reference material, not supervised examples. Include emerging fraud types (e.g. digital arrest, fake recruitment, investment, refund, impersonation, QR/payment, deepfake-assisted impersonation) as defensive categories with genuine counterpart cases. Do not create scam scripts or infer synthetic voice from suspicion.

## Freshness and reproducibility

As of 2026-12-20, the official release checks target ATT&CK 20.1 (pinned commit), CAPEC 3.9 (version + XML SHA-256), CISA KEV 2026.12.18 (1,861, exact blob) and the three selected published CVE records (exact blob). The method checks these snapshots, not the complete CVE catalog or current fraud trends.

Run `python threat-intelligence/check_freshness.py` with network access; nonzero exit means source drift or failure to verify. A scheduled GitHub Actions check is read-only: it never overwrites pinned data, follows suspicious links, or retrains models. On drift, review upstream changes and terms, produce a new versioned projection, validate and submit a PR. Historical datasets stay pinned for reproducible comparisons; they cannot be made current by re-downloading. Require recent consented labels, monitor false alarms and drift, and review before model promotion. Future reputation feeds should refresh at provider-permitted intervals and expire or retract observations. Advisory and dataset-license review remains manual.

## Deferred

- Bulk licensed ATT&CK/CAPEC and CVE ingestion and versioned refresh/review jobs beyond the read-only reference check; source terms review before storage.
- Permitted reputation feeds, consented event collection, feature extraction, label adjudication and model evaluation.
- Android live API integration and production security. Day 1 remains synthetic-only; the offline datasets are never wired to event ingestion. Only the separate freshness checker contacts fixed official source endpoints.

Validate from repository root: `python threat-intelligence/validate.py`.
