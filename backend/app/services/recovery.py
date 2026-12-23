"""Use the existing graph and assistance state, without inventing attribution or loss."""
from app.models.event import EventRecord
from app.models.workspace import Workspace
from app.models.assistance import AssistanceState
from app.models.recovery import EvidenceEntry, RecoveryRecord, RecoveryState, RecoveryStep
from app.services.assistance import RBI, I4C

MATERIAL = {
    "web": "Redacted screenshot and the reported website origin.",
    "email": "Original email and headers kept privately; a redacted copy for review.",
    "call": "Call log with reported time and caller identifier; no recording required.",
    "sms": "Redacted message screenshot with the sender and time.",
    "notification": "Redacted notification screenshot and app name.",
    "transaction": "Redacted receipt or statement and masked transaction reference.",
}


def build(workspace: Workspace, anchor: EventRecord, assistance: AssistanceState,
          history: list[RecoveryRecord]) -> RecoveryState:
    case = next((c for c in workspace.incidents if anchor.event_id in c.event_ids), None)
    member_ids = set(case.event_ids) if case else {anchor.event_id}
    member_ids.add(anchor.event_id)
    latest_evidence = {r.change.event_id: r for r in history if r.change.kind == "evidence"}
    latest_steps = {r.change.step_id: r for r in history if r.change.kind == "step"}
    evidence = []
    for event in sorted((e for e in workspace.events if e.event_id in member_ids),
                        key=lambda e: (e.occurred_at, str(e.event_id))):
        prior = latest_evidence.get(event.event_id)
        evidence.append(EvidenceEntry(
            event_id=event.event_id, channel=event.event_type,
            relation="selected_report" if event.event_id == anchor.event_id else "candidate_group",
            occurred_at=event.occurred_at, captured_at=event.captured_at, ingested_at=event.ingested_at,
            occurrence_offset=event.occurrence_offset, source=event.source, network=event.network,
            indicators=event.indicators, requested_action=event.context.requested_action,
            disclosed_type=event.context.sensitive_info_shared, suggested_material=MATERIAL[event.event_type],
            status=prior.change.status if prior else "not_reviewed",
            status_recorded_at=prior.recorded_at if prior else None,
        ))
    answers = {a.question_id: a.choice for a in assistance.answers}
    steps = []

    def add(step_id, title, instruction, urgency, basis, source=None):
        prior = latest_steps.get(step_id)
        steps.append(RecoveryStep(
            step_id=step_id, title=title, instruction=instruction, urgency=urgency, basis=basis,
            source_reference=source, status=prior.change.status if prior else "not_started",
            status_recorded_at=prior.recorded_at if prior else None,
        ))

    # Urgency is based on the anchor's report and responses, not on a candidate correlation.
    if assistance.priority == "protect_now":
        add("contact_provider", "Secure the affected account",
            "For an actual incident, contact the bank or account provider immediately using its official app or a separately trusted number. Ask about securing access and disputing unauthorized activity. Do not wait to gather evidence.",
            "immediate", ["selected_report", "assistance:protect_now"], RBI)
    elif any(answers.get(q) == "unsure" for q in ("sensitive_shared", "unrecognized_payment")):
        add("contact_provider", "Check possible exposure",
            "If you may have disclosed sensitive details or discover unauthorized activity, contact the affected provider immediately through a separately trusted contact.",
            "immediate", ["selected_report", "assistance:uncertain_exposure"], RBI)
    if assistance.recovery_review_recommended:
        add("report_financial_fraud", "Report suspected financial cyber fraud",
            "In India, promptly call 1930 and use the official cybercrime reporting portal. Keep the acknowledgement privately. This app does not submit a report.",
            "immediate", ["answer:unrecognized_payment=yes"], I4C)
    if answers.get("ongoing_contact") == "yes":
        add("stop_contact", "Stop the suspicious interaction",
            "End contact and independently verify the request. Do not share secret values.",
            "immediate", ["answer:ongoing_contact=yes"])
    add("verify_request", "Verify independently",
        "Use a trusted channel to verify the reported request. Do not rely on links or contact details from the suspicious interaction.",
        "next", ["selected_report"])
    add("preserve_evidence", "Organize evidence privately",
        "Keep existing records safely. Review each report and mark whether relevant material has been retained privately or is unavailable. Redact secrets from working copies; do not upload files here.",
        "next", ["evidence_register"])
    if assistance.priority == "protect_now":
        add("review_account", "Review account activity",
            "Check recent activity with the affected provider. Flag any unfamiliar transactions and keep provider case references privately.",
            "next", ["assistance:protect_now"], RBI)
    add("track_followup", "Record follow-up progress",
        "If you contacted a provider or authority, use its official channels to follow up. Keep acknowledgement numbers privately. Mark completion here only as your own report.",
        "follow_up", ["selected_report"])

    # A factual working draft excludes contact identities, arbitrary summaries and secret values.
    lines = [
        "SYNTHETIC DEMO — working incident summary; not an official complaint.",
        f"Selected report: {anchor.event_id} ({anchor.event_type}).",
        "All observations are unverified. Candidate grouping is not proof of a common attacker or financial loss.",
        "Reported chronology (timestamps as recorded):",
    ]
    for item in evidence:
        lines.append(f"- {item.occurred_at.isoformat()} | {item.channel} | {item.relation.replace('_', ' ')} | report {item.event_id} | material {item.status.replace('_', ' ')}.")
    if assistance.answers:
        lines.append("User-reported answers about the selected interaction only:")
        lines.extend(f"- {a.question_id.replace('_', ' ')}: {a.choice}." for a in assistance.answers)
    lines += ["Review accuracy and add any required verified information privately before reporting.",
              "No external submission, confirmed loss, attribution, or recovery outcome is represented."]
    return RecoveryState(
        workspace_id=workspace.workspace_id, anchor_event_id=anchor.event_id,
        candidate_incident_id=case.incident_id if case else None,
        revision=len(history), workspace_revision=workspace.revision, assistance_revision=assistance.revision,
        priority=assistance.priority, evidence=evidence,
        candidate_links=[link for link in (workspace.assessment.candidate_links if workspace.assessment else [])
                         if link.left_event_id in member_ids and link.right_event_id in member_ids],
        selected_report_answers=assistance.answers,
        steps=steps, review_draft="\n".join(lines),
        limitations=[
            "Fictional reports only; no files or secret values are accepted. Metadata is not original evidence or a chain-of-custody record.",
            "Related reports are candidate-group observations, not verified facts about the selected interaction.",
            "Priorities use only the selected report and its answers. Progress is self-reported and does not prove contact, complaint submission or money recovery.",
            "Urgent guidance remains visible even if a step is marked done. No bank contact, blocking, filing or external requests occur.",
        ],
    )
