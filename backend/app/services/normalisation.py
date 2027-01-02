"""Local, deterministic normalisation. No network requests or threat verdicts."""
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import uuid4
from app.models.event import ActionContext, EventRecord, EventSource, EventSubmission, Indicator, IntakeProvenance, NetworkObservation, StoredContext


def extract_indicators(source: EventSource, network: list[NetworkObservation], context: ActionContext) -> list[Indicator]:
    indicators: list[Indicator] = []

    def add(kind, value, path, provenance="reported", role=None):
        if value is not None:
            item = Indicator(kind=kind, value=value, field_path=path, provenance=provenance, role=role)
            if item not in indicators:
                indicators.append(item)

    def link(value, path):
        if value:
            add("url_origin", value, path, "derived_from_report")
            host = urlsplit(value).hostname
            from ipaddress import ip_address
            try:
                add("ip", ip_address(host).compressed, path, "derived_from_report", "url_host_literal")
            except ValueError:
                add("domain", host, path, "derived_from_report")

    channel = source.channel
    if channel == "web":
        link(source.url, "source.url")
    elif channel == "sms":
        add("sender_id", source.sender_id, "source.sender_id", role="sms_sender")
        if source.sender_id and source.sender_id.startswith("+"):
            import re
            if re.fullmatch(r"\+[1-9]\d{6,14}", source.sender_id):
                add("phone", source.sender_id, "source.sender_id", "derived_from_report", "sms_sender")
        for i, value in enumerate(source.links):
            link(value, f"source.links[{i}]")
    elif channel == "call":
        add("phone", source.caller_number, "source.caller_number", role="caller")
    elif channel == "email":
        add("email", source.sender_email, "source.sender_email", role="sender")
        add("email", source.reply_to, "source.reply_to", role="reply_to")
        for i, value in enumerate(source.links):
            link(value, f"source.links[{i}]")
    elif channel == "transaction":
        add("merchant", source.merchant, "source.merchant")
    elif channel == "notification":
        add("app_package", source.package_name, "source.package_name")
        link(source.link, "source.link")

    for i, observation in enumerate(network):
        add("ip", observation.ip, f"network[{i}].ip", role=observation.role)
    add("organisation", context.claimed_organisation, "context.claimed_organisation")
    return indicators


def normalise(submission: EventSubmission, intake: IntakeProvenance | None = None) -> EventRecord:
    source = submission.source
    return EventRecord(
        event_id=uuid4(),
        event_type=source.channel,
        source=source,
        occurred_at=submission.occurred_at.astimezone(timezone.utc),
        occurrence_offset=submission.occurred_at.strftime("%z"),
        captured_at=submission.captured_at.astimezone(timezone.utc) if submission.captured_at else None,
        ingested_at=datetime.now(timezone.utc),
        network=[
            obs.model_copy(update={"observed_at": obs.observed_at.astimezone(timezone.utc)})
            if obs.observed_at else obs for obs in submission.network
        ],
        context=StoredContext(**submission.context.model_dump(), intake=intake),
        indicators=extract_indicators(source, submission.network, submission.context),
        collection_method=submission.collection_method,
        consent_to_store=submission.consent_to_store,
    )
