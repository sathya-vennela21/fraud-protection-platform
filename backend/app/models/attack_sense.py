"""CE-13: explainable, unverified defensive review hypotheses."""
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, Field

from app.models.detection import FindingCode
from app.models.enrichment import SourceId, SourceStatus
from app.models.event import Channel, StrictModel

PatternCode = Literal["possible_social_engineering", "sensitive_request_review",
                      "installation_request_review", "reported_sensitive_disclosure"]


class HypothesisEvidence(StrictModel):
    event_id: UUID
    channel: Channel
    occurred_at: AwareDatetime
    finding_code: FindingCode
    evidence_fields: list[str] = Field(min_length=1, max_length=20)
    basis: Literal["reported", "derived_from_report"]


class DirectSupport(StrictModel):
    evidence: HypothesisEvidence
    matched_kinds: list[Literal["url_origin", "phone", "email"]] = Field(min_length=1, max_length=3)
    anchor_fields: list[str] = Field(min_length=1, max_length=50)
    related_fields: list[str] = Field(min_length=1, max_length=50)
    gap_seconds: float = Field(ge=0, le=1800)


class HypothesisReference(StrictModel):
    source_id: SourceId
    reference_id: str = Field(min_length=1, max_length=64)
    name: str | None = Field(default=None, max_length=256)
    status: Literal["candidate_reference", "reference_not_found", "source_unavailable"]
    # A taxonomy pointer is not evidence of actual technique execution.
    applicability: Literal["unverified"] = "unverified"


class AttackHypothesis(StrictModel):
    hypothesis_id: str
    pattern_code: PatternCode
    title: str
    state: Literal["suspected_unverified", "review_only"]
    support_level: Literal["single_report", "directly_linked_reports"]
    anchor: HypothesisEvidence
    direct_support: list[DirectSupport] = Field(max_length=5)
    additional_direct_support_count: int = Field(ge=0)
    references: list[HypothesisReference] = Field(max_length=3)
    explanation: str
    alternatives: list[str]
    verification_needed: list[str]


class CveApplicability(StrictModel):
    status: Literal["not_assessable"] = "not_assessable"
    kev_source_status: SourceStatus | Literal["not_evaluated"]
    candidate_cves: list[str] = Field(default_factory=list, max_length=0)
    missing_requirements: list[str]
    explanation: str


class AttackSenseAssessment(StrictModel):
    version: Literal["1.0"] = "1.0"
    mode: Literal["synthetic_demo"] = "synthetic_demo"
    verdict: Literal["unverified"] = "unverified"
    reference_context: Literal["not_evaluated", "catalog_assessed"]
    hypotheses: list[AttackHypothesis]
    no_hypothesis_event_ids: list[UUID]
    cve_applicability: CveApplicability
    limitations: list[str]
