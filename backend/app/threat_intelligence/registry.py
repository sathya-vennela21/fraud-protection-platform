"""Source-policy loading; ingestion is disabled unless a source is explicitly approved."""
import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

DEFAULT_INVENTORY = Path(__file__).with_name("source_inventory.json")


class Source(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_id: str
    publisher: str
    source_kind: Literal["project_synthetic", "community_feed", "government_dataset", "research_dataset", "reference_only"]
    approval_status: Literal["approved", "pending_review", "rejected"]
    ingestion_enabled: bool
    license_status: Literal["project_authored", "verified", "unverified", "not_applicable"]
    commercial_use: Literal["approved", "not_verified", "not_applicable"]
    dataset_version: str
    reviewed_on: str
    review_due_days: int = Field(ge=1, le=365)
    collection_dates: str
    label_quality: str
    notes: str
    source_url: str | None = None


def load_sources(path: Path = DEFAULT_INVENTORY) -> dict[str, Source]:
    data = json.loads(path.read_text(encoding="utf-8"))
    sources = [Source.model_validate(item) for item in data["sources"]]
    result = {source.source_id: source for source in sources}
    if len(result) != len(sources):
        raise ValueError("Source inventory contains duplicate source IDs")
    for source in result.values():
        if source.ingestion_enabled != (source.approval_status == "approved"):
            raise ValueError(f"Inconsistent ingestion approval for source {source.source_id}")
        if source.approval_status == "approved" and source.license_status == "unverified":
            raise ValueError(f"Unverified license cannot be approved for ingestion: {source.source_id}")
        if source.commercial_use == "approved" and source.license_status not in {"verified", "project_authored"}:
            raise ValueError(f"Commercial use cannot be approved without verified rights: {source.source_id}")
    return result
