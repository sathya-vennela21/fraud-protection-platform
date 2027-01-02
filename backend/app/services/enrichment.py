"""Deterministic reference joins; no exploit applicability, inference or alert routing."""
from app.intelligence.runtime import RuntimeCatalog, USABLE
from app.models.enrichment import EnrichedReference, EventIntelligence, IntelligenceEnrichment

LIMITATIONS = [
    "References are contextual review aids, not suspected or confirmed attack techniques, attribution, or evidence of fraud.",
    "CVE applicability is not assessed without affected product, version and independent exploit evidence. KEV membership alone is insufficient.",
    "Only exact reserved synthetic domain examples are compared; no live indicator reputation or verified fraud incident data.",
    "Source freshness is recorded at assessment time, not continuously updated on saved results. No network requests are made during assessment.",
]


def _reference(catalog, source, identifier, kind, basis, fields, codes, rationale):
    status = catalog.sources[source].status
    row = catalog.records.get(source, {}).get(identifier) if status in USABLE else None
    return EnrichedReference(
        source_id=source, reference_id=identifier, kind=kind, basis=basis,
        status="reference_found" if row else "reference_not_found" if status in USABLE else "source_unavailable",
        name=row["name"] if row else None, finding_codes=codes,
        evidence_fields=sorted(set(fields)), rationale=rationale,
    )


def _domain_evidence(event):
    # URL domains and reported email sender/reply-to domains only. No phone,
    # IP, organization, user name, fuzzy, suffix or third-party reputation match.
    domains = {}
    for indicator in event.indicators:
        if indicator.kind == "domain":
            domain = indicator.value
        elif indicator.kind == "email" and indicator.field_path in {"source.sender_email", "source.reply_to"}:
            domain = indicator.value.rsplit("@", 1)[-1]
        else:
            continue
        domains.setdefault(domain, set()).add(indicator.field_path)
    return domains


def enrich(events, detections, catalog: RuntimeCatalog):
    by_id = {event.event_id: event for event in events}
    results = []
    for detection in detections:
        event = by_id[detection.event_id]
        refs = []
        for finding in detection.findings:
            if finding.code == "sensitive_request":
                refs.append(_reference(catalog, "social_engineering", "SE-03", "social_engineering_cue",
                                       "reported_cue", finding.evidence_fields, [finding.code],
                                       "Reported request for sensitive information; legitimacy remains unverified."))
                if event.event_type in {"call", "email", "sms", "notification"}:
                    # Deliberately reference broad taxonomy entries only, not an
                    # inferred technique/subtechnique or mapped attack scenario.
                    for source, identifier, kind in (
                        ("attack_enterprise", "T1566", "contextual_technique_reference"),
                        ("capec", "CAPEC-98", "contextual_attack_pattern_reference"),
                    ):
                        refs.append(_reference(catalog, source, identifier, kind, "contextual_reference",
                                               finding.evidence_fields, [finding.code],
                                               "Phishing taxonomy reference for reviewing a reported sensitive request in a communication channel; applicability is not established."))
            elif finding.code == "reported_install_request":
                refs.append(_reference(catalog, "social_engineering", "SE-08", "social_engineering_cue",
                                       "reported_cue", finding.evidence_fields, [finding.code],
                                       "Reported installation request; remote access or malicious software is not established."))
        domains = _domain_evidence(event)
        indicator_check = "not_applicable"
        if domains:
            indicator_check = "source_unavailable"
            if catalog.sources["demo_indicators"].status in USABLE:
                indicator_check = "no_exact_match"
                for identifier, row in sorted(catalog.records.get("demo_indicators", {}).items()):
                    attrs = row["attributes"]
                    value = attrs.get("value")
                    # Only authored, reserved .invalid fixtures; never echo real domains.
                    if (attrs.get("type") == "domain" and isinstance(value, str)
                            and value.endswith(".invalid") and value in domains):
                        refs.append(_reference(catalog, "demo_indicators", identifier, "synthetic_indicator",
                                               "exact_synthetic_domain", domains[value], [],
                                               "Exact match to a reserved fictional domain example only; not live reputation."))
                        indicator_check = "synthetic_match"
        results.append(EventIntelligence(event_id=event.event_id, channel=event.event_type,
                                         references=refs, indicator_check=indicator_check))
    return IntelligenceEnrichment(catalog_state=catalog.state, assessed_at=catalog.assessed_at,
                                  sources=list(catalog.sources.values()), events=results,
                                  limitations=LIMITATIONS)
