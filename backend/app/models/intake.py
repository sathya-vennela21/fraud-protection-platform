"""CE-15: narrowly scoped synthetic, structured metadata intake.

The client attests to fictional data before preview and explicitly approves
storage later. Neither client labels nor source metadata prove authenticity.
"""
import re
from ipaddress import ip_address, ip_network
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import AwareDatetime, BeforeValidator, Field, model_validator

from app.models.event import (
    ActionContext, EventSource, EventSubmission, Indicator,
    IntakeProvenance, NetworkObservation, StrictModel,
)

DOC_NETS = tuple(ip_network(x) for x in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))
DEMO_PHONE = re.compile(r"\+1[2-9][0-9]{2}55501[0-9]{2}\Z")
DEMO_LABEL = re.compile(r"Demo(?:[ -][A-Za-z]{1,20}){0,6}\Z", re.I)
DEMO_PACKAGE = re.compile(r"(?:example|demo|test)(?:\.[a-z][a-z0-9_]{0,30}){1,5}\Z")


def documentation_ip(value: str) -> bool:
    address = ip_address(value)
    return any(address in net for net in DOC_NETS)


def fictional_host(host: str) -> bool:
    try:
        return documentation_ip(host)
    except ValueError:
        return host.lower().endswith((".example", ".test", ".invalid"))


def explicit_true(value):
    if value is not True:
        raise ValueError("Explicit boolean confirmation required")
    return value


ExplicitTrue = Annotated[Literal[True], BeforeValidator(explicit_true)]


class IntakeDraft(StrictModel):
    submission_id: UUID
    fictional_only: ExplicitTrue
    client: Literal["structured_api", "android_debug", "dashboard"] = "structured_api"
    source_method: Literal["manual_metadata", "selected_metadata_export", "built_in_fixture"]
    source: EventSource
    occurred_at: AwareDatetime
    captured_at: AwareDatetime | None = None
    network: list[NetworkObservation] = Field(default_factory=list, max_length=30)
    context: ActionContext = Field(default_factory=ActionContext)

    @model_validator(mode="after")
    def synthetic_metadata(self):
        source = self.source
        # This narrow rehearsal gate intentionally does not allow live addresses,
        # full messages, raw headers, arbitrary sender IDs or transaction IDs.
        def require(condition):
            if not condition:
                raise ValueError("Only reserved or explicitly demo metadata is accepted")

        for label in (source.application, self.context.claimed_organisation):
            require(label is None or bool(DEMO_LABEL.fullmatch(label)))
        channel = source.channel
        links = []
        if channel == "web":
            links = [source.url]
        elif channel == "sms":
            require(source.sender_id is None or bool(DEMO_PHONE.fullmatch(source.sender_id))
                    or bool(re.fullmatch(r"DEMO(?:-[A-Z]{1,12})?", source.sender_id)))
            links = source.links
        elif channel == "call":
            require(source.caller_number is None or bool(DEMO_PHONE.fullmatch(source.caller_number)))
        elif channel == "email":
            for address in (source.sender_email, source.reply_to):
                if address is not None:
                    local, host = address.rsplit("@", 1)
                    require(bool(re.fullmatch(r"[A-Za-z][A-Za-z._-]{0,39}", local)) and fictional_host(host))
            require(source.message_id is None)
            links = source.links
        elif channel == "transaction":
            require(source.merchant is None or bool(DEMO_LABEL.fullmatch(source.merchant)))
            # Rehearsal accepts only a single fixed fictional reference.
            require(source.masked_reference in (None, "****1234"))
            require(source.amount_minor is None or source.amount_minor <= 100_000_000)
        elif channel == "notification":
            require(source.package_name is None or bool(DEMO_PACKAGE.fullmatch(source.package_name)))
            links = [source.link] if source.link else []
        for link in links:
            require(fictional_host(urlsplit(link).hostname))
        for observation in self.network:
            require(documentation_ip(observation.ip))
        return self

    def submission(self) -> EventSubmission:
        # Construct the ordinary UEM only after explicit approval in the API.
        return EventSubmission(source=self.source, occurred_at=self.occurred_at,
                               captured_at=self.captured_at, network=self.network,
                               context=self.context.model_dump(), collection_method="synthetic_fixture",
                               consent_to_store=True)

    def provenance(self) -> IntakeProvenance:
        return IntakeProvenance(client=self.client, source_method=self.source_method)


class IntakePreview(StrictModel):
    draft: IntakeDraft
    indicators: list[Indicator]
    occurred_at_utc: AwareDatetime
    occurrence_offset: str
    verification_status: Literal["unverified"] = "unverified"
    preview_token: str
    expires_at: AwareDatetime


class IntakeConfirmation(StrictModel):
    draft: IntakeDraft
    preview_token: str = Field(min_length=1, max_length=128)
    consent_to_store_and_assess: ExplicitTrue
