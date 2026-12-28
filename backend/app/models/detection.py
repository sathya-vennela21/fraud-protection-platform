"""Versioned, server-generated observations for the conventional detector."""
from typing import Literal
from uuid import UUID

from pydantic import Field

from app.models.event import Channel, StrictModel

FindingCode = Literal[
    "sensitive_request", "reported_disclosure", "mail_auth_anomaly",
    "cleartext_url", "literal_ip_url", "idn_encoded_url", "nondefault_url_port",
    "reply_domain_mismatch", "reported_link", "reported_payment_request",
    "reported_install_request", "reported_transaction_status",
]
FindingLevel = Literal["context", "review", "verify_first", "protect_now"]
DetectionPriority = Literal["insufficient_evidence", "review", "verify_first", "protect_now"]


class DetectionFinding(StrictModel):
    code: FindingCode
    level: FindingLevel
    basis: Literal["reported", "derived_from_report"]
    evidence_fields: list[str] = Field(min_length=1, max_length=20)
    observation: str


class EventDetection(StrictModel):
    event_id: UUID
    channel: Channel
    detector_version: Literal["1.0"] = "1.0"
    mode: Literal["synthetic_demo"] = "synthetic_demo"
    verdict: Literal["unverified"] = "unverified"
    priority: DetectionPriority
    findings: list[DetectionFinding]
    not_assessed: list[str]
