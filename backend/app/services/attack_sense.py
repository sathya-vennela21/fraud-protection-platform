"""Conservative hypothesis generation from CE-10/12 and existing direct edges.

No new graph edges, scoring, live lookups, exploit testing or inferred attribution.
"""
from app.models.attack_sense import (
    AttackHypothesis, AttackSenseAssessment, CveApplicability, DirectSupport,
    HypothesisEvidence, HypothesisReference,
)

COMMUNICATION = {"call", "email", "sms", "notification"}
MAX_DIRECT_SUPPORT = 5

# Project-authored review rules, not calibrated classifier labels or a MITRE crosswalk.
RULES = {
    "possible_social_engineering": (
        "Possible deceptive sensitive-information request", "suspected_unverified",
        "A communication report describes a request for authentication or credential information. Treat this as a suspected social-engineering pattern for review only.",
        ["The request may have been misreported or associated with legitimate authentication."],
        ["Independently verify the requester through a trusted channel.",
         "Review the authorized interaction evidence to establish whether the request was deceptive."],
    ),
    "sensitive_request_review": (
        "Sensitive-information request review", "review_only",
        "A sensitive request is reported outside a communication channel. A normal authentication or account workflow may explain it.",
        ["A legitimate login or verification flow may request authentication information."],
        ["Verify the original source and context independently before classifying the request."],
    ),
    "installation_request_review": (
        "Software installation request review", "review_only",
        "A report describes an installation request, not verified installation, malware or remote access.",
        ["An approved application installation or update may be legitimate."],
        ["Verify software publisher and the reported request using an independent trusted channel."],
    ),
    "reported_sensitive_disclosure": (
        "Potential account exposure after reported disclosure", "review_only",
        "The reporter indicates sensitive information was shared. This is an exposure concern, not evidence of exploit execution, unauthorized payment or an identified attacker.",
        ["The disclosure may relate to legitimate account activity; the reported outcome is unverified."],
        ["Verify the affected account and reported disclosure independently; confirm any financial outcome with the provider."],
    ),
}
ALLOWED_REFERENCES = {
    "possible_social_engineering": {("social_engineering", "SE-03"), ("attack_enterprise", "T1566"), ("capec", "CAPEC-98")},
    "sensitive_request_review": {("social_engineering", "SE-03")},
    "installation_request_review": {("social_engineering", "SE-08")},
    "reported_sensitive_disclosure": set(),
}


def _evidence(event, finding):
    return HypothesisEvidence(event_id=event.event_id, channel=event.event_type,
                              occurred_at=event.occurred_at, finding_code=finding.code,
                              evidence_fields=finding.evidence_fields, basis=finding.basis)


def _pattern(event, code):
    if code == "sensitive_request":
        return "possible_social_engineering" if event.event_type in COMMUNICATION else "sensitive_request_review"
    if code == "reported_install_request":
        return "installation_request_review"
    if code == "reported_disclosure":
        return "reported_sensitive_disclosure"
    return None


def _refs(enriched_event, finding, pattern):
    if enriched_event is None:
        return []
    result = []
    for ref in enriched_event.references:
        if (ref.source_id, ref.reference_id) not in ALLOWED_REFERENCES[pattern]:
            continue
        if finding.code not in ref.finding_codes or not set(ref.evidence_fields).issubset(finding.evidence_fields):
            continue
        # Only names from a CE-12 usable reference result may be exposed.
        result.append(HypothesisReference(
            source_id=ref.source_id, reference_id=ref.reference_id,
            name=ref.name if ref.status == "reference_found" else None,
            status="candidate_reference" if ref.status == "reference_found" else ref.status,
        ))
    return result


def assess_attack_sense(events, detections, links, enrichment):
    by_id = {event.event_id: event for event in events}
    findings = {d.event_id: {f.code: f for f in d.findings} for d in detections}
    enriched = {item.event_id: item for item in enrichment.events} if enrichment else {}
    adjacent = {}
    for link in links:
        adjacent.setdefault(link.left_event_id, []).append((link, link.right_event_id, True))
        adjacent.setdefault(link.right_event_id, []).append((link, link.left_event_id, False))
    hypotheses, no_hypothesis = [], []
    for detection in detections:
        event = by_id[detection.event_id]
        before = len(hypotheses)
        for finding in detection.findings:
            pattern = _pattern(event, finding.code)
            if pattern is None:
                continue
            title, state, explanation, alternatives, verification = RULES[pattern]
            direct = []
            # Only an existing exact cross-channel edge AND the same reported cue
            # supports the social-engineering hypothesis. Never walk paths or join
            # the separate transaction/disclosure to a communication hypothesis.
            if pattern == "possible_social_engineering":
                for link, other_id, anchor_left in adjacent.get(event.event_id, []):
                    other = by_id[other_id]
                    other_finding = findings[other_id].get("sensitive_request")
                    if other.event_type not in COMMUNICATION or not other_finding:
                        continue
                    pairs = [(m.left, m.right) if anchor_left else (m.right, m.left) for m in link.matches]
                    direct.append(DirectSupport(
                        evidence=_evidence(other, other_finding),
                        matched_kinds=sorted({m.kind for m in link.matches}),
                        anchor_fields=sorted({a.field_path for a, _ in pairs})[:50],
                        related_fields=sorted({b.field_path for _, b in pairs})[:50],
                        gap_seconds=link.gap_seconds,
                    ))
            direct.sort(key=lambda item: (item.evidence.occurred_at, str(item.evidence.event_id)))
            hypotheses.append(AttackHypothesis(
                hypothesis_id=f"{pattern}:{event.event_id}", pattern_code=pattern,
                title=title, state=state,
                support_level="directly_linked_reports" if direct else "single_report",
                anchor=_evidence(event, finding), direct_support=direct[:MAX_DIRECT_SUPPORT],
                additional_direct_support_count=max(0, len(direct) - MAX_DIRECT_SUPPORT),
                references=_refs(enriched.get(event.event_id), finding, pattern),
                explanation=explanation, alternatives=alternatives, verification_needed=verification,
            ))
        if len(hypotheses) == before:
            no_hypothesis.append(event.event_id)
    kev_status = next((s.status for s in enrichment.sources if s.source_id == "cisa_kev"),
                      "not_evaluated") if enrichment else "not_evaluated"
    return AttackSenseAssessment(
        reference_context="catalog_assessed" if enrichment is not None else "not_evaluated",
        hypotheses=hypotheses, no_hypothesis_event_ids=no_hypothesis,
        cve_applicability=CveApplicability(
            kev_source_status=kev_status,
            missing_requirements=["Verified affected product identity", "Verified installed/affected version",
                                  "Authoritative affected-version criteria", "Independent evidence of exploit applicability or exploitation"],
            explanation="Current reports and the KEV projection do not provide verified affected-product/version or exploit evidence. No CVE is assigned even when KEV is current.",
        ),
        limitations=[
            "All hypotheses are unverified. Suspected describes a review candidate, not a confirmed attack or calibrated probability.",
            "Directly linked reports are not independent corroboration or proof of a common attacker. No new or transitive edges are inferred.",
            "Separate disclosure and transaction reports do not prove money loss or membership in an attack chain.",
            "Catalog candidates are contextual taxonomy references at assessment time, never proof of technique execution; missing sources are not safe verdicts.",
            "No CVE applicability, model inference, scoring, incident membership, alert or protective guidance changes are made.",
        ],
    )
