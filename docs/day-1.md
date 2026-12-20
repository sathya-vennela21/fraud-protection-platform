# Day 1 engineering contract — UEM v1.0

## Goal

Accept a suspicious event, preserve its reported origin and observation metadata,
normalise reusable indicators, and store the record for future correlation.

    Manual or synthetic source report
                  |
                  v
          FastAPI ingestion
                  |
                  v
       Channel-specific validation
                  |
                  v
       Normalisation and extraction
                  |
                  v
       Unified Event Record v1.0
                  |
                  v
        Local SQLite repository
                  |
                  v
          Retrieve event by ID

Detection, correlation, and AttackSense consume these records in later milestones.

## Data contract

| Group | Intended meaning |
|---|---|
| schema_version, event_id, event_type | Server-assigned identifier, schema release, channel |
| source | Discriminated channel metadata; originating application and entry point where known |
| occurred_at, occurrence_offset | Reported occurrence, converted to UTC with original numeric offset retained |
| captured_at | Optional reported capture time, converted to UTC |
| ingested_at | UTC server receipt/normalisation time |
| network[] | Reported IP, role, port, protocol, observation time and observation provenance |
| context | Claimed organisation, reported requested action, type (not value) of sensitive information shared, optional pre-sanitised summary |
| indicators[] | Typed extracted entities with field paths, roles and reported/derived provenance |
| collection_method, verification_status | Submitted collection method; verification remains unverified |
| consent_to_store | Affirmative consent required even for the local demo |
| risk_score, incident_id, related_event_ids | Reserved server-owned detection/correlation outputs; unset on Day 1 |

### Source channel fields

| Channel | Source-specific information |
|---|---|
| web | HTTP(S) URL origin |
| sms | Sender ID; link origins |
| call | E.164 phone number, direction, duration |
| email | Sender, reply-to, message ID, supplied SPF/DKIM/DMARC results, link origins |
| transaction | Merchant, amount in minor currency units, currency code, masked reference, status |
| notification | Application package and optional link origin |

Every source supports application and entry point. Unknown values remain null/unknown or an empty list rather than fabricated. Network is optional and empty when there is no observation; phone numbers and SMS senders do not imply an Internet address. Ports are accepted only alongside explicit network addresses and roles. A URL origin's explicit port is part of the URL, not proof that a connection occurred.

Origins are canonicalised (host lowercase/IDNA, IPv6 compressed); query and fragment are discarded, along with path. Embedded credentials cause rejection. Exact URLs, redirects, full email headers, attachments and raw SMS content are intentionally deferred until a secure evidence collection workflow exists. Email domain casing is normalized but local part casing is retained. Indicators are candidate entities, not maliciousness verdicts or verified identities.

## Future attack intelligence (not Day 1)

During the detection/intelligence milestones design an evidence-backed assessment object for suspected attack patterns, pattern IDs, applicable CVEs, TTP and tactic mapping, attack stages, assessment confidence and evidence links. Keep vulnerability references separate from behavior. A suspected fraud pattern need not have any CVE. Do not infer a technique, pattern or vulnerability only from a shared host/IP; retain uncertainty and alternative hypotheses.

## Engineering decisions and limitations

- Follow the approved PROJECT BLUEPRINT: Python/FastAPI, modular ingestion and future PostgreSQL/Supabase, Android and dashboard.
- Day 1 uses SQLite as a disposable local adapter; production PostgreSQL schema/migrations and authentication are upcoming foundation work.
- Only manual or synthetic submission, no access to the user's device inbox, DNS, website or payment provider.
- No automated detection, correlation or risk scoring; samples have shared entities so future correlation can be tested.
- No raw evidence upload, evidence hashes, incident creation, data retention/deletion automation, multi-user support or collection consent UI yet.
- Never enter real personal or financial information. The API rejects unexpected fields and masks validation error bodies but cannot guarantee redaction of free text in allowed fields.
- A live production service requires authentication and authorisation, isolation, secure persistence, purpose/retention controls, rate and body-size limits, and safe enrichment controls.
- Fixtures use fictional reserved domains, documentation IP ranges and a fictional North American 555 phone number. These values are not live intelligence.

## Acceptance

- API responds to health and documentation endpoints.
- All six channel payloads validate against the common model.
- Reports receive server-assigned ID and receipt time, and source and network provenance are preserved.
- Indicators for shared phone or website can be compared without declaring a link.
- Invalid payloads (including attempted client verdicts/secret fields) are rejected.
- The saved event can be retrieved after an app restart.
