"""Server-generated CE-12 reference context, not an attack classification."""
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, StringConstraints
from typing import Annotated

from app.models.detection import FindingCode
from app.models.event import Channel, StrictModel

SourceId = Literal["cisa_kev", "attack_enterprise", "attack_mobile", "capec",
                   "social_engineering", "demo_indicators", "demo_incidents"]
SourceMode = Literal["official_reference", "curated_reference", "synthetic"]
SourceStatus = Literal["current", "reviewed_local", "missing", "stale", "refresh_failed",
                       "invalid_snapshot", "catalog_unavailable"]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class ReferenceSnapshot(StrictModel):
    version: Annotated[str, StringConstraints(pattern=r"^[0-9]+(?:\.[0-9]+){1,3}$", max_length=64)]
    upstream_released_at: str = Field(max_length=64)
    checked_at: AwareDatetime
    payload_sha256: Sha256
    projection_sha256: Sha256
    record_count: int = Field(ge=1)
    license: str = Field(min_length=1, max_length=32_000)


class CatalogSource(StrictModel):
    source_id: SourceId
    publisher: str
    mode: SourceMode
    status: SourceStatus
    source_url: str | None
    terms_url: str | None
    last_attempted_at: AwareDatetime | None = None
    snapshot: ReferenceSnapshot | None = None


class EnrichedReference(StrictModel):
    source_id: SourceId
    reference_id: str = Field(min_length=1, max_length=64)
    kind: Literal["social_engineering_cue", "contextual_technique_reference",
                  "contextual_attack_pattern_reference", "synthetic_indicator"]
    status: Literal["reference_found", "reference_not_found", "source_unavailable"]
    name: str | None = Field(default=None, max_length=256)
    finding_codes: list[FindingCode] = Field(max_length=12)
    evidence_fields: list[str] = Field(min_length=1, max_length=50)
    rationale: str
    basis: Literal["reported_cue", "contextual_reference", "exact_synthetic_domain"]


class EventIntelligence(StrictModel):
    event_id: UUID
    channel: Channel
    references: list[EnrichedReference]
    indicator_check: Literal["not_applicable", "source_unavailable", "no_exact_match", "synthetic_match"]
    cve_assessment: Literal["not_assessed_no_applicability_evidence"] = "not_assessed_no_applicability_evidence"
    verdict: Literal["unverified"] = "unverified"


class IntelligenceEnrichment(StrictModel):
    version: Literal["1.0"] = "1.0"
    mode: Literal["synthetic_demo"] = "synthetic_demo"
    catalog_state: Literal["not_provisioned", "unavailable", "partial", "ready"]
    # Time of the catalog read; absent when no catalog was provisioned.
    assessed_at: AwareDatetime | None
    sources: list[CatalogSource]
    events: list[EventIntelligence]
    limitations: list[str]
