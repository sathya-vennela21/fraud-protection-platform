"""CE-14 evidence graph: bounded chronological review paths, not inferred attacks."""
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, Field

from app.models.detection import FindingCode
from app.models.event import Channel, StrictModel

StageCode = Literal["website_report", "channel_report", "link_reported", "mail_auth_anomaly",
                    "sensitive_request", "reported_disclosure", "payment_request",
                    "installation_request", "transaction_status"]
GraphMatchKind = Literal["url_origin", "phone", "email"]


class GraphStage(StrictModel):
    code: StageCode
    finding_code: FindingCode | None = None
    evidence_fields: list[str] = Field(min_length=1, max_length=20)


class GraphNode(StrictModel):
    event_id: UUID
    channel: Channel
    occurred_at: AwareDatetime
    stages: list[GraphStage]
    hypothesis_ids: list[str]


class GraphMatchPath(StrictModel):
    kind: GraphMatchKind
    from_field: str
    to_field: str


class GraphHop(StrictModel):
    from_event_id: UUID
    to_event_id: UUID
    gap_seconds: float = Field(gt=0, le=1800)
    matches: list[GraphMatchPath] = Field(min_length=1)


class ReviewPath(StrictModel):
    path_id: str
    ordering: Literal["reported_time_only"] = "reported_time_only"
    event_ids: list[UUID] = Field(min_length=2, max_length=6)
    hops: list[GraphHop] = Field(min_length=1, max_length=5)
    span_seconds: float = Field(gt=0, le=3600)
    attention_event_ids: list[UUID] = Field(min_length=1)
    channel_count: int = Field(ge=2, le=6)


class GraphComponent(StrictModel):
    component_key: str
    event_ids: list[UUID] = Field(min_length=2, max_length=50)
    direct_edge_count: int = Field(ge=1)
    non_direct_pair_count: int = Field(ge=0)
    equal_time_edge_count: int = Field(ge=0)
    span_seconds: float = Field(ge=0)
    spans_path_window: bool
    bridge_event_ids: list[UUID]
    review_paths: list[ReviewPath] = Field(max_length=8)
    omitted_representative_count: int = Field(ge=0)


class NearbyReport(StrictModel):
    event_id: UUID
    gap_seconds: float = Field(gt=0, le=1800)


class SeparateObservation(StrictModel):
    event_id: UUID
    status: Literal["no_direct_match"] = "no_direct_match"
    preceding_attention_reports: list[NearbyReport] = Field(max_length=5)
    omitted_preceding_count: int = Field(ge=0)
    timeline_context_only: Literal[True] = True


class FraudGraphAssessment(StrictModel):
    version: Literal["1.0"] = "1.0"
    mode: Literal["synthetic_demo"] = "synthetic_demo"
    verdict: Literal["unverified"] = "unverified"
    path_window_seconds: Literal[3600] = 3600
    max_path_events: Literal[6] = 6
    max_paths_per_component: Literal[8] = 8
    nodes: list[GraphNode]
    components: list[GraphComponent]
    separate_observations: list[SeparateObservation]
    limitations: list[str]
