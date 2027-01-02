"""Deterministic, network-free, synthetic-only correlation and protective guidance."""
from datetime import timedelta
from itertools import combinations

from app.models.event import EventRecord, Indicator
from app.models.investigation import (
    AssessmentSignal, CandidateLink, InvestigationAssessment, MatchEvidence,
    ProtectiveAction,
)

from app.services.detection import detect, PROTECTIVE_SIGNAL_CODES
from app.intelligence.runtime import RuntimeCatalog
from app.services.enrichment import enrich
from app.services.attack_sense import assess_attack_sense
from app.services.fraud_graph import assess_fraud_graph

WINDOW = timedelta(minutes=30)
MAX_EVENTS = 50
LINK_KINDS = {"url_origin", "phone", "email"}


def _usable_indicators(event: EventRecord) -> dict[tuple[str, str], Indicator]:
    """Only exact matching normalized observations; one evidence path per key.

    Organization, merchant, app, domain-only and IP observations are retained in
    the original event, but cannot establish a cross-channel candidate link.
    """
    indicators = {}
    for item in sorted(event.indicators, key=lambda i: (i.kind, i.value, i.field_path, i.role or "")):
        if item.kind in LINK_KINDS:
            indicators.setdefault((item.kind, item.value), item)
    return indicators


def assess(events: list[EventRecord], intelligence: RuntimeCatalog | None = None) -> InvestigationAssessment:
    if not 1 <= len(events) <= MAX_EVENTS or len({e.event_id for e in events}) != len(events):
        raise ValueError("Select one to fifty distinct events")
    if any(e.collection_method != "synthetic_fixture" for e in events):
        raise ValueError("Only synthetic demo events may be assessed")

    # Reported occurrence time, not ingestion order. Only supplied records are evaluated.
    ordered = sorted(events, key=lambda e: (e.occurred_at, str(e.event_id)))
    # Detect each observation first. Candidate links still require exact evidence.
    detection_results = [detect(event) for event in ordered]
    enrichment = enrich(ordered, detection_results, intelligence) if intelligence is not None else None
    indexes = {e.event_id: _usable_indicators(e) for e in ordered}
    links = []
    linked = set()
    for left, right in combinations(ordered, 2):
        gap = right.occurred_at - left.occurred_at
        if gap > WINDOW or left.event_type == right.event_type:
            continue
        l_idx, r_idx = indexes[left.event_id], indexes[right.event_id]
        shared = sorted(l_idx.keys() & r_idx.keys())
        if not shared:
            continue
        links.append(CandidateLink(
            left_event_id=left.event_id, right_event_id=right.event_id,
            left_channel=left.event_type, right_channel=right.event_type,
            gap_seconds=gap.total_seconds(),
            matches=[MatchEvidence(kind=kind, left=l_idx[(kind, value)],
                                   right=r_idx[(kind, value)]) for kind, value in shared],
        ))
        linked.update((left.event_id, right.event_id))

    attack_sense = assess_attack_sense(ordered, detection_results, links, enrichment)
    fraud_graph = assess_fraud_graph(ordered, detection_results, links, attack_sense)

    signals = []
    routed = {"sensitive_request": [], "reported_disclosure": [], "mail_auth_anomaly": []}
    for result in detection_results:
        for finding in result.findings:
            if finding.code in PROTECTIVE_SIGNAL_CODES:
                routed[finding.code].append(result.event_id)
                signals.append(AssessmentSignal(code=finding.code, event_id=result.event_id,
                                                channel=result.channel, observation=finding.observation))
    requested, disclosed, mail = (routed[code] for code in
                                   ("sensitive_request", "reported_disclosure", "mail_auth_anomaly"))

    actions = []
    if disclosed:
        priority = "protect_now"
        actions.append(ProtectiveAction(
            code="contact_provider",
            instruction="If sensitive details were disclosed to an unverified party, stop the interaction and contact the affected bank or account provider immediately through its official app or a trusted contact.",
            evidence_event_ids=disclosed,
        ))
        actions.append(ProtectiveAction(
            code="review_account",
            instruction="Review account activity with the provider. Ask about restricting affected payment access and securing credentials; report any unauthorized transaction immediately. In India, suspected financial cyber fraud can also be reported through 1930 or cybercrime.gov.in.",
            evidence_event_ids=disclosed,
        ))
    elif requested:
        priority = "verify_first"
    elif mail or links:
        priority = "review"
    else:
        priority = "insufficient_evidence"

    if requested:
        actions.append(ProtectiveAction(
            code="pause_sensitive_request",
            instruction="Do not share OTPs, PINs or passwords with a requester. Pause the interaction and verify the request independently through the organization's official contact.",
            evidence_event_ids=requested,
        ))
    if mail:
        actions.append(ProtectiveAction(
            code="verify_sender",
            instruction="Verify the sender and request through a separate trusted channel rather than using links or contact details in the message.",
            evidence_event_ids=mail,
        ))
    if links:
        actions.append(ProtectiveAction(
            code="review_candidate_links",
            instruction="Review the shared identifiers and reported times. A match can be benign and does not identify an attacker or prove a common incident.",
            evidence_event_ids=[e.event_id for e in ordered if e.event_id in linked],
        ))
    if not actions:
        actions.append(ProtectiveAction(
            code="insufficient_evidence",
            instruction="There is not enough evidence to classify this report. Verify unfamiliar requests independently before acting.",
            evidence_event_ids=[e.event_id for e in ordered],
        ))
    return InvestigationAssessment(
        priority=priority, event_ids=[e.event_id for e in ordered],
        candidate_links=links,
        unlinked_event_ids=[e.event_id for e in ordered if e.event_id not in linked],
        detection_results=detection_results, intelligence_enrichment=enrichment, attack_sense=attack_sense,
        fraud_graph=fraud_graph, signals=signals, actions=actions,
        limitations=[
            "Synthetic demo only; no account, website, phone or payment verification is performed.",
            "A direct match is a candidate relationship, not fraud, attacker attribution or a confirmed incident. No transitive links are inferred.",
            "IP, domain-only, merchant and organization observations cannot independently link records. Missing observations remain unknown.",
            "Report times may be inaccurate; a selected unlinked transaction must not be described as part of the matched chain.",
            "Priority is a rules-based protective attention level, not a calibrated risk probability. No CVE, TTP or AI model verdict.",
            "FraudGraph reconstructs representative reported-time paths within existing direct relationships; it does not create inferred edges or attribute separate transactions.",
            "AttackSense offers unverified hypotheses and a CVE applicability gate; it cannot change priorities, links, incidents or alerts.",
            "Intelligence enrichment supplies reference context only; it does not score, link, create incidents or route protective alerts.",
            "Event detection findings expose additional review cues; only sensitive requests, reported disclosure and mail authentication failures feed existing protective rules. Other findings neither create links nor trigger alerts.",
        ],
    )
