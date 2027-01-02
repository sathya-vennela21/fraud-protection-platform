"""Check actual Kotlin-generated synthetic payloads against the local API.

Run from backend/: python -m tests.check_android_contract /path/to/android-uem.json
The file is produced by the Android JVM test, never by real device collection.
"""
import json
import sys
import tempfile
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import create_app


def check(path: Path):
    samples = json.loads(path.read_text(encoding="utf-8"))
    channels = {"web", "email", "call", "sms", "notification", "transaction"}
    assert isinstance(samples, list) and len(samples) == 6
    records = {}
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "events.sqlite3"
        with TestClient(create_app(db)) as client:
            for sample in samples:
                assert sample["collection_method"] == "synthetic_fixture"
                channel = sample["source"]["channel"]
                assert channel not in records
                response = client.post("/api/v1/events", json=sample)
                assert response.status_code == 201, (channel, response.status_code, response.text)
                record = response.json()
                assert record["event_type"] == channel
                assert record["source"]["entry_point"] == sample["source"]["entry_point"]
                assert record["risk_score"] is None and record["incident_id"] is None
                assert record["verification_status"] == "unverified"
                assert record["related_event_ids"] == []
                assert client.get(f"/api/v1/events/{record['event_id']}").json() == record
                records[channel] = record
            assert set(records) == channels
            assert len({e["event_id"] for e in records.values()}) == 6
            workspace = client.post("/api/v1/demo/workspaces").json()
            endpoint = "/api/v1/demo/workspaces/" + workspace["workspace_id"]
            for sample in samples:
                response = client.post(endpoint + "/events", json={"submission_id":str(uuid4()), "event":sample})
                assert response.status_code == 200, response.text
                workspace = response.json()
            assert len(workspace["events"]) == 6
            assert len(workspace["incidents"]) == 1
            assert workspace["assessment"]["priority"] == "protect_now"
            tx = next(e for e in workspace["events"] if e["event_type"]=="transaction")
            assert tx["event_id"] in workspace["assessment"]["unlinked_event_ids"]
            assert client.get(endpoint).json() == workspace
            reviewed = client.post("/api/v1/demo/workspaces").json()
            prefix = "/api/v1/demo/workspaces/" + reviewed["workspace_id"]
            for sample in samples:
                draft = {k:v for k,v in sample.items() if k not in {"collection_method", "consent_to_store"}}
                draft.update(submission_id=str(uuid4()), fictional_only=True, source_method="built_in_fixture", client="android_debug")
                response = client.post(prefix+"/intake/preview", json=draft)
                assert response.status_code == 200, response.text
                preview = response.json()
                body = {"draft":preview["draft"], "preview_token":preview["preview_token"], "consent_to_store_and_assess":True}
                response = client.post(prefix+"/intake/confirm", json=body)
                assert response.status_code == 200, response.text
                reviewed = response.json()
                assert reviewed["events"][-1]["context"]["intake"]["client"] == "android_debug"
            assert len(reviewed["events"]) == 6 and reviewed["assessment"]["priority"] == "protect_now"
            assert len(reviewed["incidents"]) == 1
        web = records["web"]
        assert web["network"][0]["ip"] == "192.0.2.12"
        assert web["network"][0]["port"] == 443
        assert web["network"][0]["role"] == "website_host"
        assert records["call"]["network"] == [] and records["sms"]["network"] == []
        assert records["transaction"]["source"]["masked_reference"] == "****1234"
        assert records["transaction"]["source"]["amount_minor"] == 150000
        with TestClient(create_app(db)) as client:
            for record in records.values():
                assert client.get(f"/api/v1/events/{record['event_id']}").json() == record
    print("Android → backend: all six generated submissions accepted, normalised, stored and retrieved.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python -m tests.check_android_contract <android-uem.json>")
    check(Path(sys.argv[1]))
