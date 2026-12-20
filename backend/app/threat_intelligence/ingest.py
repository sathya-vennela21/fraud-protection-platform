"""Offline JSONL ingestion for explicitly approved sources."""
import json
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from app.threat_intelligence.models import IntakeRecord, IntelligenceRecord
from app.threat_intelligence.normalize import deduplicate, normalize_record
from app.threat_intelligence.registry import DEFAULT_INVENTORY, load_sources


def ingest_jsonl(
    input_path: Path,
    collected_at: datetime | None = None,
    inventory_path: Path = DEFAULT_INVENTORY,
) -> list[IntelligenceRecord]:
    sources = load_sources(inventory_path)
    timestamp = collected_at or datetime.now(timezone.utc)
    records: list[IntelligenceRecord] = []
    with input_path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            try:
                intake = IntakeRecord.model_validate_json(line)
                source = sources.get(intake.source_id)
                if source is None:
                    raise ValueError(f"Unknown source: {intake.source_id}")
                records.append(normalize_record(intake, source, timestamp))
            except (ValidationError, ValueError) as exc:
                raise ValueError(f"Invalid intelligence record on line {line_number}: {exc}") from exc
    return deduplicate(records)


def write_jsonl(records: list[IntelligenceRecord], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as stream:
        for record in records:
            stream.write(record.model_dump_json() + "\n")
