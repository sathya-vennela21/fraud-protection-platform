# Security verification backlog and deployment gate

Status refers only to the Day 1 prototype. Passing normalisation tests is not penetration testing or a production security assessment.

| Priority | Requirement / test | Owner | Acceptance evidence | State |
|---|---|---|---|---|
| P0 | Local-only demo | Backend + dashboard | Bind 127.0.0.1; fixtures clearly marked synthetic; no real data permitted | Implemented convention; deployment review needed |
| P0 | Input contract | Backend | Invalid source type, IP, port, naive timestamp, unexpected secret field and attempted client verdict rejected | Partially covered by Day 1 tests |
| P0 | Secret minimisation | Backend + mobile | URL credentials rejected; path/query/fragment omitted; no actual OTP/password/card fields; all free-text paths redaction tested | Partial; secret scanning pending |
| P0 | Object ownership | Auth + backend + database | Anonymous/expired token denied; account A cannot read/write account B UUID or indirect references; RLS and service layer verified | Open |
| P0 | Bounded resource use | Backend | Oversized request denied before parsing; list/string limits; concurrent request test; rate limit with safe error | Partial; transport controls pending |
| P0 | Secure persistence | Database | TLS non-local, scoped credentials, encryption/key policy, restoration test, no DB or credentials in Git | Open |
| P0 | Consent and lifecycle | Mobile + backend | Purpose and consent version/time, revocation, deletion including derivatives/jobs/backup expiry; clear audit result | Open |
| P0 | Log sanitisation | Backend + DevOps | Validation errors and structured logs do not echo test secrets; access/error telemetry inspected | Partial; generic errors only |
| P0 | Dependency hygiene | DevOps | Locked/reviewed dependencies, secret scan, dependency scan and least-privileged CI; no unreviewed critical findings | Open |
| P1 | Safe UI | Dashboard | HTML-like values render as text, URL values not clickable, no invented linkage; keyboard, mobile and empty-state checks | Dashboard tests to verify |
| P1 | Safe enrichment | Detection | Ingestion offline; external workers scoped, blocked internal/loopback/private targets and unsafe redirects; no credentials leaked | Not applicable until enrichment |
| P1 | Evidence upload integrity | Evidence | All evidence acceptance tests in design pass, authorisation enforced, scan failures fail closed | Not applicable until upload |
| P1 | Correlation restraint | FraudGraph | Shared entity alone cannot justify attribution; isolation and confidence; false links can be corrected | Not applicable until correlation |
| P1 | Assistance safety | CyberCopilot/ThreatGuard | Injection-resistance tests with untrusted reports, evidence-backed advice, no automatic sensitive action or reporting | Not applicable until assistance |

## Exit criteria

- Day 1: threat model, data contract and evidence architecture reviewed; acceptance backlog assigned; prototype remains isolated/local with synthetic fixtures.
- Before shared or real-data deployment: all P0 controls implemented and verified, risk owners sign off documented residual risks and retention policy.
- Before any later feature activation: verify applicable P1 controls; make uncertainty visible in UI; update threat model as trust boundaries change.
