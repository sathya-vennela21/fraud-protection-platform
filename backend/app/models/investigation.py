"""Read-only Day 2 assessment contract; priorities are not probabilities."""
from typing import Literal
from uuid import UUID

from pydantic import Field, field_validator

from app.models.event import Channel, Indicator, StrictModel
from app.models.detection import EventDetection
from app.models.enrichment import IntelligenceEnrichment
from app.models.attack_sense import AttackSenseAssessment
from app.models.fraud_graph import FraudGraphAssessment

Priority = Literal["insufficient_evidence", "review", "verify_first", "protect_now"]
MatchKind = Literal["url_origin", "phone", "email"]


class InvestigationRequest(StrictModel):
    event_ids: list[UUID] = Field(min_length=1, max_length=50)

    @field_validator("event_ids")
    @classmethod
    def distinct_event_ids(cls, values):
        if len(values) != len(set(values)):
            raise ValueError("Event IDs must be distinct")
        return values


class MatchEvidence(StrictModel):
    kind: MatchKind
    left: Indicator
    right: Indicator


class CandidateLink(StrictModel):
    left_event_id: UUID
    right_event_id: UUID
    left_channel: Channel
    right_channel: Channel
    gap_seconds: float = Field(ge=0)
    matches: list[MatchEvidence]


class AssessmentSignal(StrictModel):
    code: Literal["sensitive_request", "reported_disclosure", "mail_auth_anomaly"]
    event_id: UUID
    channel: Channel
    observation: str


class ProtectiveAction(StrictModel):
    code: str
    instruction: str
    evidence_event_ids: list[UUID]


class InvestigationAssessment(StrictModel):
    rules_version: Literal["1.0"] = "1.0"
    mode: Literal["synthetic_demo"] = "synthetic_demo"
    verdict: Literal["unverified"] = "unverified"
    priority: Priority
    link_window_seconds: Literal[1800] = 1800
    event_ids: list[UUID]
    candidate_links: list[CandidateLink]
    unlinked_event_ids: list[UUID]
    # Legacy stored snapshots lack this field; an empty list means not yet evaluated.
    detection_results: list[EventDetection] = Field(default_factory=list)
    # Older persisted snapshots and offline replay have no catalog view.
    intelligence_enrichment: IntelligenceEnrichment | None = None
    attack_sense: AttackSenseAssessment | None = None
    fraud_graph: FraudGraphAssessment | None = None
    signals: list[AssessmentSignal]
    actions: list[ProtectiveAction]
    limitations: list[str]
