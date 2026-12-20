"""Generate deterministic dashboard fixtures from Day 1's synthetic submissions only."""
import json
import sys
from datetime import timedelta, timezone
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "backend"))
from app.models.event import EventSubmission
from app.services.normalisation import normalise

records = []
for path in sorted((root / "examples").glob("*.json")):
    submission = EventSubmission.model_validate_json(path.read_text(encoding="utf-8"))
    if submission.collection_method != "synthetic_fixture":
        raise ValueError(f"Expected a synthetic fixture: {path.name}")
    record = normalise(submission).model_copy(update={
        "event_id": uuid5(NAMESPACE_URL, f"fraud-protection-demo/{path.name}"),
        "ingested_at": submission.occurred_at.astimezone(timezone.utc) + timedelta(seconds=2),
    })
    records.append(record.model_dump(mode="json"))
records.sort(key=lambda event: event["occurred_at"])
output = root / "dashboard" / "src" / "data" / "events.json"
output.write_text(json.dumps(records, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"Generated {len(records)} UEM v1.0 synthetic events.")
