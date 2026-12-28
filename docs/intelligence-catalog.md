# CE-11 — Threat intelligence catalog and freshness

## Why this milestone exists

Detection Engine findings identify observed cues; an independently sourced,
freshness-aware catalog supplies references to future CE-12 enrichment and
CE-13 AttackSense. This is not an incident classifier, reputation service,
attack attribution, automated mitigation, exploit scanner, or model training
dataset. None of the existing workspace, UEM, graph, alert or assistant APIs
change. No outgoing calls originate from user reports.

## Source register

| Source ID | Data projected | Publisher / scope | Mode |
|---|---|---|---|
| cisa_kev | CVE ID, vulnerability name, vendor, product, first inclusion date | [CISA KEV mirror](https://github.com/cisagov/kev-data), [terms](https://github.com/cisagov/kev-data/blob/develop/LICENSE) | Official reference; CC0 1.0 |
| attack_enterprise | Active technique and subtechnique ID/name, tactic names, domain, modified date | [MITRE ATT&CK® Enterprise STIX 2.1](https://github.com/mitre-attack/attack-stix-data), [terms](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) | Official reference |
| attack_mobile | Same projection, Mobile collection | Same publisher and terms | Official reference |
| capec | Non-deprecated pattern ID/name, abstraction, status | [MITRE CAPEC](https://capec.mitre.org/data/downloads.html), [terms](https://capec.mitre.org/about/termsofuse.html) | Official reference |
| social_engineering | Eight defensive, reporter-observable annotation definitions | Project-authored, version 1.0 | Curated reference |
| demo_indicators | Two reserved .invalid domain examples | Project-authored | Synthetic only |
| demo_incidents | Three fictional channel-scoped scenarios with explicitly synthetic outcomes | Project-authored | Synthetic only |

Exact fixed data endpoints and resource limits live in
`backend/app/intelligence/sources.py`. Publisher license texts are in
`backend/app/intelligence/licenses/` and copied into the snapshot metadata.
MITRE ATT&CK and CAPEC are used under their published terms; no endorsement is
implied. Only minimal reference fields are stored; descriptions, attack flows,
procedure examples, links, payloads and source references contained inside
feeds are not fetched or persisted. The four publisher endpoints are approved
for this minimized reference ingestion. Re-review publisher terms when they
change; no rights are assumed for third-party links or data.

The earlier closed research/intake PRs #8/#9 are not merged by this milestone.
Their historical training data is not needed to run it.

**Important exclusions:** KEV is not the complete CVE database, and presence
does not establish exploit applicability to an observed event or device.
No live indicator reputation or verified real-world fraud incident corpus has
been approved. Inventory explicitly lists these as disabled, with requirements
for publisher terms, provenance, authorized collection, de-identification,
deduplication, revocation/expiry, independent label/outcome review, and
language coverage. No raw chats, email, payment details, secrets, private IPs,
phone numbers, or live indicators enter this catalog.

## Operation

From `backend/` (Python 3.12; no added third-party dependencies):

```shell
# Offline review-only project reference/synthetic seed:
python -m app.intelligence refresh
# Explicit opt-in to fixed publisher URLs:
python -m app.intelligence refresh --live
# Inventory, version, last attempt, record counts, and freshness:
python -m app.intelligence status
# Exact reference lookups:
python -m app.intelligence lookup social_engineering SE-03
python -m app.intelligence lookup attack_enterprise T1566
python -m app.intelligence lookup demo_indicators DEMO-IOC-01 --allow-synthetic
```

Use `--db /path/to/catalog.sqlite3` before the subcommand to select a local
catalog. The default `data/intelligence/catalog.sqlite3` is already gitignored
and separate from event databases. Each intake downloads a bounded payload
from an exact HTTPS source; redirects, arbitrary URLs, embedded feed links,
over-limit content and invalid IDs/duplicate IDs are rejected. Version,
upstream date, acquisition time, source, mode, count, license, original
SHA-256 and deterministic projection SHA-256 accompany each snapshot.
Incomplete catalogs, older releases and substantial record-count regressions
fail for review. Retrying replaces a source atomically rather than appending
duplicates. A failed refresh does not overwrite the last good data.

The current read contract is `Catalog.lookup(source_id, reference_id)`.
References are exact IDs, not searches for a real person's identity.
Each match includes provenance and freshness; not-found is never a safety
verdict. By default, absent, stale, invalid and failed-refresh sources return
no usable reference. Synthetic data requires a separate explicit opt-in.
Official sources are considered current for 48 hours after a successful fetch
of their latest publisher endpoint, even if the publisher has not issued a
new release for months. This is a freshness policy, not proof of completeness
or publisher authenticity beyond HTTPS and recorded provenance. Local curated
references require review every 90 days; reloading the same file cannot reset
the review date. Updating these requires review of the committed source file.

## Automated refresh

`.github/workflows/intelligence-refresh.yml` tests the offline fixtures,
attempts live publisher refresh on relevant PRs, runs every day at 03:23 UTC
on main and supports manual dispatch. It restores the most recent successful
main snapshot when present, then writes a new validated artifact
`intelligence-catalog` only when all enabled sources are usable. A failed
refresh fails the workflow and publishes diagnostic status separately;
last-successful artifacts remain available during the retention window. If the
previous artifact is missing or expired, restoration fails rather than silently
resetting the catalog. After review, explicitly dispatch with `bootstrap=true`
to initialize a replacement.
No automatic repository commits, production deployments, or model training.
PR artifacts are candidate snapshots, not deployed data.

For a continuously running local/backend installation, schedule the documented
CLI on the persistent database path (daily; monitor nonzero exit status).
The runtime's own catalog is not automatically populated by CI: the operator
must explicitly transfer a validated artifact or install that job locally.
CE-12 will consume the separate catalog via read-only, freshness-aware lookup
and will define how a deployed backend provisions it.

## Initial live verification

On 2026-12-28 UTC (2026-12-29 IST) the live CLI successfully refreshed all four
publisher endpoints:

| Source | Reported release | Projected records |
|---|---|---:|
| CISA KEV | 2026.12.23 | 1,867 |
| ATT&CK Enterprise | 20.2 | 706 |
| ATT&CK Mobile | 20.2 | 125 |
| CAPEC | 3.9 | 558 |

Counts describe that refresh, not permanently pinned counts or complete CVE /
incident coverage. No raw publisher payloads or runtime database are committed.

## Acceptance criteria

* Offline unit tests exercise publisher-shaped data, six intelligence
  categories, fixed destinations, field minimization, exact lookups, duplicate
  IDs, revoked/deprecated entries, bad counts, size checks, malformed XML,
  old releases, failed refresh, last-good persistence, stale/expired checks,
  checksum detection and synthetic isolation.
* A real publisher refresh is a separate verification; CI must fail loudly on
  feed incompatibility or unavailability. The source inventory never treats a
  synthetic seed or an unreachable source as live threat intelligence.
* No changes to CE-10 scoring, incident grouping or CE-05 alerts.

Remaining: full CVE/affected-product version coverage, reviewed real indicators
and fraud cases, enrichment, attack hypotheses, and their eventual API/UI
integration. All AI development remains deferred.
