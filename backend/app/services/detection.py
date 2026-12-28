"""Offline event-level detection on normalized, fictional observations only.

No network, model, reputation lookup, content parsing or attribution. The
reported source and structured context are observations, not verified facts.
"""
from ipaddress import ip_address
from urllib.parse import urlsplit

from app.models.detection import DetectionFinding, EventDetection
from app.models.event import EventRecord

SECRET_REQUESTS = {"share_otp", "share_credentials"}
SHARED_TYPES = {"otp", "credentials", "card_details"}
MAIL_FAILURES = {"fail", "softfail"}
# Only these existing strong-context rules are routed into workspace
# protective guidance and durable alerts. New findings are reviewable
# per-event information; no change to CE-05 alert policy or graph edges.
PROTECTIVE_SIGNAL_CODES = {"sensitive_request", "reported_disclosure", "mail_auth_anomaly"}
LEVEL_RANK = {"context": 0, "review": 1, "verify_first": 2, "protect_now": 3}


def _origins(event: EventRecord):
    source = event.source
    if event.event_type == "web":
        return [("source.url", source.url)]
    if event.event_type in {"sms", "email"}:
        return [(f"source.links[{i}]", value) for i, value in enumerate(source.links)]
    if event.event_type == "notification" and source.link:
        return [("source.link", source.link)]
    return []


def detect(event: EventRecord) -> EventDetection:
    if event.collection_method != "synthetic_fixture":
        raise ValueError("Only synthetic demo events may be assessed")

    findings = []
    channel = event.event_type
    source = event.source
    context = event.context

    def add(code, level, fields, observation, basis="reported"):
        findings.append(DetectionFinding(code=code, level=level, basis=basis,
                                         evidence_fields=fields, observation=observation))

    if context.requested_action in SECRET_REQUESTS:
        add("sensitive_request", "verify_first", ["context.requested_action"],
            f"Reported request to {context.requested_action.replace('_', ' ')}; legitimacy not verified.")
    if context.sensitive_info_shared in SHARED_TYPES:
        add("reported_disclosure", "protect_now", ["context.sensitive_info_shared"],
            f"Reported disclosure of {context.sensitive_info_shared.replace('_', ' ')} (type only).")

    if channel == "email":
        failed = [f"source.{field}" for field in ("spf", "dkim", "dmarc")
                  if getattr(source, field) in MAIL_FAILURES]
        if failed:
            add("mail_auth_anomaly", "review", failed,
                "Reported mail authentication failure; forwarding or configuration can also cause it.")
        if source.sender_email and source.reply_to:
            if source.sender_email.rsplit("@", 1)[1] != source.reply_to.rsplit("@", 1)[1]:
                add("reply_domain_mismatch", "review", ["source.sender_email", "source.reply_to"],
                    "Reported sender and reply-to domains differ; legitimate services may also use different domains.",
                    "derived_from_report")

    if context.requested_action == "make_payment":
        add("reported_payment_request", "context", ["context.requested_action"],
            "A payment was requested; this does not establish unauthorized payment.")
    elif context.requested_action == "install_app":
        add("reported_install_request", "review", ["context.requested_action"],
            "An app installation was requested; the app and request have not been verified.")

    origins = _origins(event)
    if origins and channel != "web":
        add("reported_link", "context", [path for path, _ in origins],
            "A link was reported; its content and reputation have not been checked.")
    for path, origin in origins:
        parts = urlsplit(origin)
        host = parts.hostname or ""
        if parts.scheme == "http":
            add("cleartext_url", "review", [path],
                "The reported origin uses HTTP rather than HTTPS. This alone does not establish fraud.",
                "derived_from_report")
        try:
            ip_address(host)
        except ValueError:
            if any(label.startswith("xn--") for label in host.split(".")):
                add("idn_encoded_url", "review", [path],
                    "The normalized host contains an internationalized domain label; inspect identity without assuming impersonation.",
                    "derived_from_report")
        else:
            add("literal_ip_url", "review", [path],
                "The reported link uses an IP literal as its host; this is not attacker attribution.",
                "derived_from_report")
        default_port = 443 if parts.scheme == "https" else 80
        if parts.port is not None and parts.port != default_port:
            add("nondefault_url_port", "review", [path],
                "The reported origin specifies a non-default port; legitimate services can use one.",
                "derived_from_report")

    if channel == "transaction" and source.status != "unknown":
        add("reported_transaction_status", "context", ["source.status"],
            "Transaction status is user-reported, not verified authorization, settlement or loss.")

    not_assessed = ["External reputation, sender identity and attribution",
                    "Actual payment authorization, loss or recovery",
                    "Attack pattern, CVE and TTP mapping"]
    if context.requested_action == "unknown":
        not_assessed.append("Requested action (unknown)")
    if context.sensitive_info_shared == "unknown":
        not_assessed.append("Sensitive information disclosure (unknown)")
    if not event.network:
        not_assessed.append("Network observations (not supplied)")
    if origins:
        not_assessed.append("URL path, query, redirects, website content and reputation")
    if channel in {"sms", "email", "notification"}:
        not_assessed.append("Message body and psychological language cues (not collected)")
    if channel == "email":
        unknown = [field.upper() for field in ("spf", "dkim", "dmarc")
                   if getattr(source, field) in {None, "unknown"}]
        if unknown:
            not_assessed.append("Unreported mail authentication: " + ", ".join(unknown))
    if channel == "call":
        not_assessed.append("Call audio, transcript and caller identity (not verified)")
    if channel == "notification":
        not_assessed.append("Originating app authenticity and notification contents")
    if channel == "transaction":
        not_assessed.append("Bank/provider confirmation")

    rank = max((LEVEL_RANK[f.level] for f in findings), default=0)
    return EventDetection(event_id=event.event_id, channel=channel,
                          priority=("insufficient_evidence", "review", "verify_first", "protect_now")[rank],
                          findings=findings, not_assessed=not_assessed)
