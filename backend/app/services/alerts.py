"""Evidence-scoped deterministic alerts; no external calls or automated blocking."""
from uuid import uuid5

from app.models.alerts import AlertFeed, ThreatAlert
from app.models.assistance import AnswerRecord
from app.models.event import EventRecord
from app.models.workspace import Workspace
from app.services.assistance import RBI, I4C

RULES = {
    "sensitive_request": ("verify_first", "Pause and verify a sensitive request",
        "Do not share OTPs, PINs, passwords or full card details. Pause and independently verify the request using a trusted official contact.", RBI),
    "reported_disclosure": ("protect_now", "Protect the affected account now",
        "If a real interaction involved disclosure to an unverified party, contact the affected bank or account provider immediately through its official app or a separately trusted number. Review account activity with the provider.", RBI),
    "mail_auth_anomaly": ("review", "Review the reported email",
        "Reported mail authentication failure may also result from configuration or forwarding. Verify the sender through a separate trusted contact.", None),
    "candidate_match": ("review", "A related report may need review",
        "Review the direct shared indicators and reported times. A match may be benign and does not establish fraud or a common attacker.", None),
    "assistance_disclosure": ("protect_now", "You reported sharing sensitive details",
        "If this is a real incident, contact the affected bank or account provider immediately through its official app or a separately trusted number. Ask about securing the affected account.", RBI),
    "assistance_payment": ("protect_now", "You reported an unfamiliar payment",
        "If this is a real incident, contact the affected bank or provider immediately. For suspected financial cyber fraud in India, use helpline 1930 and the official cybercrime reporting portal. Review any evidence before filing.", I4C),
}

ANSWER_CODES = {"sensitive_shared": "assistance_disclosure", "unrecognized_payment": "assistance_payment"}


def _alert(workspace, event, code, related=(), answer=None):
    priority, title, instruction, source = RULES[code]
    case = next((c for c in workspace.incidents if event.event_id in c.event_ids), None)
    return ThreatAlert(
        alert_id=uuid5(workspace.workspace_id, f"{event.event_id}:{code}:{answer.answer_id if answer else 'report'}"),
        anchor_event_id=event.event_id, code=code, priority=priority, title=title, instruction=instruction,
        created_at=answer.recorded_at if answer else event.ingested_at,
        evidence_event_ids=[event.event_id, *related], direct_related_event_ids=list(related),
        candidate_incident_id_at_creation=case.incident_id if case else None,
        answer_id=answer.answer_id if answer else None, source_reference=source,
    )


def after_event(feed: AlertFeed, workspace: Workspace, event: EventRecord) -> AlertFeed:
    result = workspace.assessment
    if result is None:
        return feed
    codes = [s.code for s in result.signals if s.event_id == event.event_id]
    # One bounded correlation alert for the newly accepted report, not one per edge.
    peers = sorted({link.right_event_id if link.left_event_id == event.event_id else link.left_event_id
                    for link in result.candidate_links if event.event_id in (link.left_event_id, link.right_event_id)}, key=str)
    new = [_alert(workspace,event,code) for code in codes]
    if peers:
        new.append(_alert(workspace,event,"candidate_match",related=peers))
    existing = {a.alert_id for a in feed.alerts}
    new = [a for a in new if a.alert_id not in existing]
    return feed.model_copy(update={"revision":feed.revision+1,"alerts":[*feed.alerts,*new]}) if new else feed


def after_answer(feed: AlertFeed, workspace: Workspace, event: EventRecord, answer: AnswerRecord) -> AlertFeed:
    code = ANSWER_CODES.get(answer.question_id)
    if code is None:
        return feed
    active = [a for a in feed.alerts if a.anchor_event_id == event.event_id and a.code == code and a.withdrawn_at is None]
    if answer.choice == "yes":
        # Same affirmative answer cannot flood the feed; original disclosure is independent evidence.
        if active or (code == "assistance_disclosure" and event.context.sensitive_info_shared in {"otp","credentials","card_details"}):
            return feed
        alert = _alert(workspace,event,code,answer=answer)
        if any(a.alert_id == alert.alert_id for a in feed.alerts):
            return feed
        return feed.model_copy(update={"revision":feed.revision+1,"alerts":[*feed.alerts,alert]})
    if active:
        active_ids = {a.alert_id for a in active}
        # A correction withdraws only this answer-based alert, never contradictory original evidence.
        return feed.model_copy(update={"revision":feed.revision+1,"alerts":[
            a.model_copy(update={"withdrawn_at":answer.recorded_at}) if a.alert_id in active_ids else a for a in feed.alerts
        ]})
    return feed
