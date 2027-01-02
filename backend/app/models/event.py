"""Unified Event Model v1.0: observations, not conclusions."""
from ipaddress import ip_address
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID
from pydantic import (
    AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints,
    field_validator,
)

ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Phone = Annotated[str, StringConstraints(pattern=r"^\+[1-9]\d{6,14}$")]
Currency = Annotated[str, StringConstraints(pattern=r"^[A-Z]{3}$")]
Port = Annotated[int, Field(ge=1, le=65535)]
Channel = Literal["web", "sms", "call", "email", "transaction", "notification"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def url_origin(value: str) -> str:
    """Keep scheme/host/explicit port; deliberately discard possible secret-bearing paths/query/fragment."""
    if len(value) > 2048 or any(c.isspace() for c in value):
        raise ValueError("Invalid URL")
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            raise ValueError("Only HTTP(S) URLs with hostnames are accepted")
        if parts.username is not None or parts.password is not None:
            raise ValueError("URL userinfo is not accepted")
        host = parts.hostname.rstrip(".").lower()
        try:
            address = ip_address(host)
            host = f"[{address.compressed}]" if address.version == 6 else address.compressed
        except ValueError:
            host = host.encode("idna").decode("ascii")
            import re
            if len(host) > 253 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", host):
                raise ValueError("Invalid hostname")
        port = parts.port
        if port == 0:
            raise ValueError("Invalid port")
        suffix = f":{port}" if port is not None else ""
        return f"{parts.scheme.lower()}://{host}{suffix}"
    except (UnicodeError, ValueError) as exc:
        raise ValueError("Invalid HTTP(S) URL") from exc


class SourceBase(StrictModel):
    application: ShortText | None = None
    entry_point: Literal["browser", "sms_inbox", "call_interface", "email_inbox",
                         "payment_app", "notification", "unknown"] = "unknown"


class WebSource(SourceBase):
    channel: Literal["web"]
    url: str = Field(max_length=2048)
    _clean_url = field_validator("url")(url_origin)


class SMSSource(SourceBase):
    channel: Literal["sms"]
    sender_id: ShortText | None = None
    links: list[str] = Field(default_factory=list, max_length=20)
    @field_validator("links")
    @classmethod
    def clean_links(cls, values):
        return [url_origin(v) for v in values]


class CallSource(SourceBase):
    channel: Literal["call"]
    caller_number: Phone | None = None
    direction: Literal["incoming", "outgoing", "unknown"] = "unknown"
    duration_seconds: int | None = Field(default=None, ge=0, le=86400)


class EmailSource(SourceBase):
    channel: Literal["email"]
    sender_email: ShortText | None = None
    reply_to: ShortText | None = None
    message_id: ShortText | None = None
    links: list[str] = Field(default_factory=list, max_length=20)
    spf: Literal["pass", "fail", "neutral", "softfail", "unknown"] | None = None
    dkim: Literal["pass", "fail", "unknown"] | None = None
    dmarc: Literal["pass", "fail", "unknown"] | None = None

    @field_validator("sender_email", "reply_to")
    @classmethod
    def clean_email(cls, value):
        if value is None:
            return None
        if value.count("@") != 1 or any(c.isspace() for c in value):
            raise ValueError("Expected an email address")
        local, domain = value.rsplit("@", 1)
        if not local or not domain:
            raise ValueError("Expected an email address")
        return f"{local}@{domain.lower()}"

    @field_validator("links")
    @classmethod
    def clean_links(cls, values):
        return [url_origin(v) for v in values]


class TransactionSource(SourceBase):
    channel: Literal["transaction"]
    merchant: ShortText | None = None
    amount_minor: int | None = Field(default=None, ge=0)
    currency: Currency | None = None
    masked_reference: Annotated[str, StringConstraints(pattern=r"^\*{2,16}[A-Z0-9]{1,4}$")] | None = None
    status: Literal["reported", "pending", "completed", "failed", "unknown"] = "unknown"


class NotificationSource(SourceBase):
    channel: Literal["notification"]
    package_name: ShortText | None = None
    link: str | None = Field(default=None, max_length=2048)
    @field_validator("link")
    @classmethod
    def clean_link(cls, value):
        return url_origin(value) if value else None


EventSource = Annotated[
    WebSource | SMSSource | CallSource | EmailSource | TransactionSource | NotificationSource,
    Field(discriminator="channel"),
]


class NetworkObservation(StrictModel):
    """Each address has an explicit role; none is a verified attacker's IP."""
    role: Literal["website_host", "mail_relay", "reported_source", "reported_destination"]
    ip: str
    port: Port | None = None
    protocol: Literal["tcp", "udp", "http", "https", "smtp", "unknown"] = "unknown"
    observed_at: AwareDatetime | None = None
    origin: Literal["user_report", "supplied_header", "supplied_dns_record", "synthetic_fixture"]
    @field_validator("ip")
    @classmethod
    def validate_ip(cls, value):
        if "%" in value:
            raise ValueError("Scoped IP not supported")
        return ip_address(value).compressed


class ActionContext(StrictModel):
    claimed_organisation: ShortText | None = None
    requested_action: Literal["click_link", "share_otp", "share_credentials",
                              "make_payment", "install_app", "none", "unknown"] = "unknown"
    sensitive_info_shared: Literal["otp", "credentials", "card_details", "none", "unknown"] = "unknown"


class Context(ActionContext):
    # This is a user-written, already sanitized summary; do not submit original messages.
    sanitised_summary: Annotated[str, StringConstraints(max_length=1000)] | None = None


class IntakeProvenance(StrictModel):
    version: Literal["1.0"] = "1.0"
    method: Literal["reviewed_metadata"] = "reviewed_metadata"
    client: Literal["structured_api", "android_debug", "dashboard"]
    source_method: Literal["manual_metadata", "selected_metadata_export", "built_in_fixture"]
    consent_scope: Literal["store_and_assess_synthetic_report"] = "store_and_assess_synthetic_report"


class StoredContext(Context):
    # Additive server metadata; omit absent provenance for existing snapshots/clients.
    intake: IntakeProvenance | None = Field(default=None, exclude_if=lambda value: value is None)


class EventSubmission(StrictModel):
    source: EventSource
    occurred_at: AwareDatetime
    captured_at: AwareDatetime | None = None
    network: list[NetworkObservation] = Field(default_factory=list, max_length=30)
    context: Context = Field(default_factory=Context)
    collection_method: Literal["manual_report", "synthetic_fixture"] = "manual_report"
    consent_to_store: Literal[True]
    # No raw content or file uploads in Day 1. Only synthetic/demo data.


class Indicator(StrictModel):
    kind: Literal["url_origin", "domain", "phone", "sender_id", "email", "ip", "organisation", "merchant", "app_package"]
    value: str
    field_path: str
    provenance: Literal["reported", "derived_from_report"]
    role: str | None = None


class EventRecord(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    event_id: UUID
    event_type: Channel
    source: EventSource
    occurred_at: AwareDatetime
    occurrence_offset: str
    captured_at: AwareDatetime | None
    ingested_at: AwareDatetime
    network: list[NetworkObservation]
    context: StoredContext
    indicators: list[Indicator]
    collection_method: Literal["manual_report", "synthetic_fixture"]
    verification_status: Literal["unverified"] = "unverified"
    consent_to_store: Literal[True]
    # Reserved outputs: later engines populate these, not the submitting client.
    risk_score: float | None = None
    incident_id: UUID | None = None
    related_event_ids: list[UUID] = Field(default_factory=list)
