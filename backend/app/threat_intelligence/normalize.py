"""Normalize approved, structured intelligence without fetching or opening indicators."""
import hashlib
import json
from datetime import datetime, timezone

from app.threat_intelligence.models import (
    IntelligenceRecord,
    IntakeRecord,
    Provenance,
)
from app.threat_intelligence.registry import Source


def normalize_record(
    intake: IntakeRecord,
    source: Source,
    collected_at: datetime,
    source_updated_at: datetime | None = None,
) -> IntelligenceRecord:
    if not source.ingestion_enabled or source.approval_status != "approved":
        raise ValueError(f"Source is not approved for ingestion: {source.source_id}")
    if intake.source_id != source.source_id:
        raise ValueError("Record source ID does not match the approved source")
    if source.source_kind == "project_synthetic" and intake.evidence_status != "synthetic":
        raise ValueError("Project-generated records must remain labeled synthetic")
    if intake.evidence_status == "officially_confirmed":
        if source.source_kind != "government_dataset" or intake.confidence_basis != "official_record":
            raise ValueError("Official confirmation requires an approved government source and official record basis")
    if intake.evidence_status == "corroborated" and intake.confidence_basis != "cross_source_corroboration":
        raise ValueError("Corroborated records require a cross-source confidence basis")
    if intake.confidence_basis == "synthetic_test_value" and intake.evidence_status != "synthetic":
        raise ValueError("Synthetic confidence values cannot support real-world claims")

    normalized = intake.model_dump(
        mode="json",
        exclude={"source_id", "source_record_id", "published_at"},
    )
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    record_key = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    provenance = Provenance(
        source_id=source.source_id,
        publisher=source.publisher,
        source_record_id=intake.source_record_id,
        dataset_version=source.dataset_version,
        collected_at=collected_at.astimezone(timezone.utc),
        published_at=intake.published_at.astimezone(timezone.utc) if intake.published_at else None,
        source_updated_at=source_updated_at.astimezone(timezone.utc) if source_updated_at else None,
    )
    return IntelligenceRecord(
        record_key=record_key,
        record_type=intake.record_type,
        label=intake.label,
        evidence_status=intake.evidence_status,
        confidence=intake.confidence,
        confidence_basis=intake.confidence_basis,
        taxonomy_tags=intake.taxonomy_tags,
        indicators=intake.indicators,
        country_code=intake.country_code,
        aggregate_case_count=intake.aggregate_case_count,
        observed_at=intake.observed_at.astimezone(timezone.utc) if intake.observed_at else None,
        published_at=intake.published_at.astimezone(timezone.utc) if intake.published_at else None,
        ingested_at=collected_at.astimezone(timezone.utc),
        provenance=[provenance],
    )


def deduplicate(records: list[IntelligenceRecord]) -> list[IntelligenceRecord]:
    """Collapse identical normalized records while retaining each source's provenance."""
    unique: dict[str, IntelligenceRecord] = {}
    for record in records:
        previous = unique.get(record.record_key)
        if previous is None:
            unique[record.record_key] = record
            continue
        provenances = {
            (p.source_id, p.source_record_id): p
            for p in [*previous.provenance, *record.provenance]
        }
        unique[record.record_key] = previous.model_copy(
            update={"provenance": list(provenances.values())}
        )
    return [unique[key] for key in sorted(unique)]
