"""Export the actual backend rules engine's two fictional demonstration windows."""
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "backend"))
from app.models.event import EventRecord
from app.services.investigation import assess

data = root / "dashboard/src/data"
events = [EventRecord.model_validate(e) for e in json.loads((data / "events.json").read_text(encoding="utf-8"))]
results = {
    "before_disclosure": assess([e for e in events if e.event_type != "transaction"]).model_dump(mode="json"),
    "full_window": assess(events).model_dump(mode="json"),
}
(data / "investigation.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("Generated two synthetic assessment snapshots from the backend engine.")
