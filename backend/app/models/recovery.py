"""RecoveryBridge: metadata register and user-reported progress, not evidence custody."""
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field
from app.models.event import Channel, EventSource, NetworkObservation, Indicator, StrictModel
from app.models.assistance import AnswerRecord
from app.models.investigation import CandidateLink, Priority

EvidenceStatus = Literal["not_reviewed", "retained_privately", "unavailable"]
StepStatus = Literal["not_started", "in_progress", "reported_done"]
StepId = Literal["contact_provider", "report_financial_fraud", "stop_contact", "verify_request",
                 "preserve_evidence", "review_account", "track_followup"]


class EvidenceChange(StrictModel):
    kind: Literal["evidence"]
    event_id: UUID
    status: EvidenceStatus


class StepChange(StrictModel):
    kind: Literal["step"]
    step_id: StepId
    status: StepStatus


Change = Annotated[EvidenceChange | StepChange, Field(discriminator="kind")]


class RecoveryUpdate(StrictModel):
    update_id: UUID
    expected_revision: int = Field(ge=0)
    expected_workspace_revision: int = Field(ge=0)
    expected_assistance_revision: int = Field(ge=0)
    change: Change


class RecoveryRecord(StrictModel):
    update_id: UUID
    change: Change
    recorded_at: AwareDatetime


class EvidenceEntry(StrictModel):
    event_id: UUID
    channel: Channel
    relation: Literal["selected_report", "candidate_group"]
    occurred_at: AwareDatetime
    captured_at: AwareDatetime | None
    ingested_at: AwareDatetime
    occurrence_offset: str
    source: EventSource
    network: list[NetworkObservation]
    indicators: list[Indicator]
    collection_method: Literal["synthetic_fixture"] = "synthetic_fixture"
    verification_status: Literal["unverified"] = "unverified"
    requested_action: str
    disclosed_type: str
    suggested_material: str
    status: EvidenceStatus = "not_reviewed"
    status_recorded_at: AwareDatetime | None = None


class RecoveryStep(StrictModel):
    step_id: StepId
    title: str
    instruction: str
    urgency: Literal["immediate", "next", "follow_up"]
    basis: list[str]
    source_reference: str | None = None
    status: StepStatus = "not_started"
    status_recorded_at: AwareDatetime | None = None


class RecoveryState(StrictModel):
    workspace_id: UUID
    anchor_event_id: UUID
    candidate_incident_id: UUID | None
    mode: Literal["synthetic_demo"] = "synthetic_demo"
    policy_version: Literal["1.0"] = "1.0"
    verdict: Literal["unverified"] = "unverified"
    revision: int = Field(ge=0)
    workspace_revision: int = Field(ge=0)
    assistance_revision: int = Field(ge=0)
    priority: Priority
    evidence: list[EvidenceEntry]
    candidate_links: list[CandidateLink]
    selected_report_answers: list[AnswerRecord]
    steps: list[RecoveryStep]
    review_draft: str
    limitations: list[str]
