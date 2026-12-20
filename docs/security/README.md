# Security and privacy foundation

Day 1 • Engineer 4 • Design and acceptance criteria

**Decision:** the current prototype is suitable only for fictional, local demonstrations. This design is not a security certification or approval to process real incidents.

Read these in order:

1. [Threat model](threat-model.md) — assets, trust boundaries, abuse cases and residual risks.
2. [Data protection contract](data-protection.md) — collection, minimisation, access, retention and deletion.
3. [Evidence architecture](evidence-architecture.md) — future evidence lifecycle, provenance and integrity.
4. [Security verification backlog](verification-backlog.md) — gates and acceptance tests.

These documents complement the Day 1 Unified Event Model (UEM v1.0) and the existing API. They intentionally do not add collection permissions, evidence uploads, threat scoring, CVE references or TTP mapping. No claim is made that the planned controls are already implemented.

## Ownership

- Backend: enforce validation, authentication and object-level authorisation before any shared deployment.
- Android: consent, minimal collection, secure on-device handling, explicit sharing actions.
- Database/storage: tenant isolation, retention/deletion and encryption controls.
- Dashboard: display only authorised, sanitised, non-executable data; separate observation from inference.
- Security owner: review design changes, track risks and evidence of control effectiveness.

**Merge order:** merge the Day 1 backend foundation first; this design-only contribution can be reviewed in parallel.
