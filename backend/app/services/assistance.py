"""Rule-based CyberCopilot and ThreatGuard. No model or external operations."""
from app.models.assistance import AssistanceAction, AssistanceQuestion, AssistanceState, AnswerRecord
from app.models.event import EventRecord
from app.models.workspace import Workspace
from app.services.investigation import assess

QUESTIONS = {
    "sensitive_shared": "For this reported interaction, did you share an OTP, PIN, password or card details? Do not enter the values.",
    "unrecognized_payment": "Do you see a payment you do not recognize that you believe relates to this reported interaction?",
    "ongoing_contact": "Are you still interacting with the caller, sender or website in this report?",
    "provider_contacted": "Have you contacted the affected bank or account provider using its official app or a separately trusted contact?",
}
RBI = "https://rbi.org.in/commonperson/images/FAME202426022024.pdf"
I4C = "https://cybercrime.gov.in/"


def view(workspace: Workspace, event: EventRecord, history: list[AnswerRecord]) -> AssistanceState:
    latest = {a.question_id: a for a in history}
    answer = lambda key: latest[key].choice if key in latest else None
    requested = event.context.requested_action in {"share_otp", "share_credentials"}
    disclosed = event.context.sensitive_info_shared in {"otp", "credentials", "card_details"}
    reported_shared = answer("sensitive_shared") == "yes"
    reported_payment = answer("unrecognized_payment") == "yes"
    uncertainty = any(answer(key) == "unsure" for key in ("sensitive_shared", "unrecognized_payment"))
    base = assess([event])
    urgent = disclosed or reported_shared or reported_payment
    stage = ("reported_unrecognized_payment" if reported_payment else
             "reported_disclosure" if disclosed or reported_shared else
             "reported_sensitive_request" if requested else "insufficient_evidence")
    priority = ("protect_now" if urgent else "verify_first" if requested or uncertainty or answer("ongoing_contact") == "yes" else base.priority)
    ordered = ["sensitive_shared", "unrecognized_payment", "ongoing_contact"]
    if urgent:
        ordered.append("provider_contacted")
    pending = next((q for q in ordered if q not in latest), None)
    question = AssistanceQuestion(question_id=pending, prompt=QUESTIONS[pending]) if pending else None

    notes = ["Only this selected report and its answers are assessed. Nothing is treated as a verified fraud verdict."]
    if requested:
        notes.append("Original report contains a request for sensitive information.")
    if disclosed:
        notes.append("Original report records information disclosure (type only).")
    if disclosed and answer("sensitive_shared") == "no":
        notes.append("The latest answer conflicts with the original report. Verify the discrepancy; protective guidance remains precautionary.")
    if reported_payment:
        notes.append("User reports an unrecognized payment; the platform has not verified authorization or financial loss.")
    notes.extend(f"User response: {key.replace('_',' ')} — {latest[key].choice}." for key in ordered if key in latest)

    actions = []
    def add(code, instruction, basis, source=None):
        actions.append(AssistanceAction(code=code, instruction=instruction, basis=basis, source_reference=source))
    if urgent:
        causes = []
        if disclosed: causes.append("event:context.sensitive_info_shared")
        if reported_shared: causes.append("answer:sensitive_shared")
        if reported_payment: causes.append("answer:unrecognized_payment")
        if answer("provider_contacted") == "yes":
            add("provider_followup", "You reported contacting your provider. Confirm the protective steps and keep its case reference; contact it again immediately if new unauthorized activity appears.", causes+["answer:provider_contacted"], RBI)
        else:
            add("contact_provider_now", "If this is a real incident, contact the affected bank or account provider immediately through its official app or a separately trusted number. Ask about securing the affected account and restricting payment access.", causes, RBI)
        add("review_account", "Review recent activity with your provider and report any unauthorized transaction. Do not retry the suspicious payment.", causes, RBI)
        if reported_payment:
            add("report_financial_fraud", "For suspected financial cyber fraud in India, promptly call 1930 and use the official cybercrime reporting portal. Review any complaint before submitting it.", ["answer:unrecognized_payment"], I4C)
        add("retain_evidence", "Keep redacted screenshots, dates and existing complaint references privately. Do not share secret values in this app.", causes)
    if uncertainty and not urgent:
        add("check_possible_exposure", "If you may have shared sensitive details or discover an unauthorized transaction, contact the affected provider immediately using a separately trusted contact.", [f"answer:{q}" for q in ("sensitive_shared", "unrecognized_payment") if answer(q) == "unsure"], RBI)
    if answer("ongoing_contact") == "yes":
        add("stop_interaction", "Stop the suspicious interaction. Verify independently before continuing.", ["answer:ongoing_contact"])
    if requested or urgent or uncertainty:
        basis = (["event:context.requested_action"] if requested else []) + (["event:context.sensitive_info_shared"] if disclosed else [])
        basis += [f"answer:{q}" for q in ("sensitive_shared", "unrecognized_payment") if answer(q) in {"yes","unsure"}]
        add("never_share_secrets", "Do not share OTPs, PINs, passwords or full card details with a requester. Independently verify the request.", basis, RBI)
    if not actions:
        add("verify_independently", "There is not enough information to establish fraud. Check unfamiliar requests through a separately trusted contact.", ["selected_report"])
    case = next((c for c in workspace.incidents if event.event_id in c.event_ids), None)
    return AssistanceState(
        workspace_id=workspace.workspace_id, event_id=event.event_id,
        candidate_incident_id=case.incident_id if case else None,
        revision=len(history), stage=stage, priority=priority, question=question,
        answers=[latest[q] for q in QUESTIONS if q in latest], actions=actions,
        observations=notes, recovery_review_recommended=reported_payment,
    )
