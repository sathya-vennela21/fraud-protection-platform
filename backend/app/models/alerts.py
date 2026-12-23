"""ThreatGuard alert feed: precautions, never a confirmed fraud verdict."""
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, Field
from app.models.event import StrictModel

AlertCode = Literal["sensitive_request", "reported_disclosure", "mail_auth_anomaly",
                    "candidate_match", "assistance_disclosure", "assistance_payment"]


class ThreatAlert(StrictModel):
    alert_id: UUID
    anchor_event_id: UUID
    code: AlertCode
    priority: Literal["review", "verify_first", "protect_now"]
    title: str
    instruction: str
    created_at: AwareDatetime
    evidence_event_ids: list[UUID]
    direct_related_event_ids: list[UUID] = Field(default_factory=list)
    candidate_incident_id_at_creation: UUID | None = None
    answer_id: UUID | None = None
    source_reference: str | None = None
    acknowledged_at: AwareDatetime | None = None
    withdrawn_at: AwareDatetime | None = None
    verdict: Literal["unverified"] = "unverified"


class AlertFeed(StrictModel):
    workspace_id: UUID
    mode: Literal["synthetic_demo"] = "synthetic_demo"
    policy_version: Literal["1.0"] = "1.0"
    revision: int = Field(default=0, ge=0)
    alerts: list[ThreatAlert] = Field(default_factory=list)


class AlertAcknowledgement(StrictModel):
    expected_revision: int = Field(ge=0)
