"""Atomic per-source catalog snapshots and freshness-aware exact reference lookup."""
import hashlib
import http.client
import xml.etree.ElementTree as ET
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .ingestion import SCHEMA_VERSION, RejectedFeed, fetch, project, read_local
from .sources import BY_ID, DISABLED, SOURCES

DEFAULT_DB = Path("data/intelligence/catalog.sqlite3")


def utc_now():
    return datetime.now(UTC)


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def parse_time(value):
    parsed = datetime.fromisoformat(value)
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


class Catalog:
    def __init__(self, path=DEFAULT_DB, clock=utc_now, *, read_only=False):
        self.path = Path(path)
        self.clock = clock
        if read_only:
            # Never create a catalog or write schema/data from an assessment.
            self.db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA query_only=ON")
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=30)
        self.db.row_factory = sqlite3.Row
        with self.db:
            self.db.execute("""CREATE TABLE IF NOT EXISTS snapshots (
                source_id TEXT PRIMARY KEY, metadata TEXT NOT NULL, records TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS attempts (
                source_id TEXT PRIMARY KEY, attempted_at TEXT NOT NULL,
                outcome TEXT NOT NULL CHECK(outcome IN ('success','failed')), error TEXT)""")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def _snapshot(self, source_id):
        row = self.db.execute("SELECT metadata, records FROM snapshots WHERE source_id=?", (source_id,)).fetchone()
        return (json.loads(row["metadata"]), json.loads(row["records"])) if row else (None, [])

    def refresh(self, source_id, *, live=False, loader=fetch):
        source = BY_ID[source_id]
        if source.url is not None and not live:
            raise ValueError("live intake requires explicit opt-in")
        started = self.clock().isoformat()
        try:
            raw = loader(source) if source.url else read_local(source)
            version, released, records = project(source, raw)
            now = self.clock()
            release = parse_time(released)
            if release > now + timedelta(days=1):
                raise RejectedFeed("future release date")
            old, _ = self._snapshot(source_id)
            if old:
                if len(records) * 5 < old["record_count"] * 4:
                    raise RejectedFeed("large record-count decrease requires review")
                if release < parse_time(old["upstream_released_at"]):
                    raise RejectedFeed("older publisher release requires review")
                if old["checked_at"] > started:
                    raise RejectedFeed("newer refresh already installed")
            metadata = {
                "schema_version": SCHEMA_VERSION, "source_id": source_id, "kind": source.kind,
                "publisher": source.publisher, "source_url": source.url,
                "terms_url": source.terms_url, "license": source.license_text(), "mode": source.mode,
                "version": version, "upstream_released_at": released, "checked_at": now.isoformat(),
                "payload_sha256": digest(raw), "projection_sha256": digest(encode(records).encode()),
                "record_count": len(records),
            }
            # Write records, metadata and successful attempt in the same transaction;
            # the previous committed snapshot survives failure or interruption.
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                latest, _ = self._snapshot(source_id)
                if latest != old:
                    raise RejectedFeed("concurrent refresh; retry")
                self.db.execute("""INSERT INTO snapshots VALUES(?,?,?)
                    ON CONFLICT(source_id) DO UPDATE SET metadata=excluded.metadata,records=excluded.records""",
                    (source_id, encode(metadata), encode(records)))
                self._attempt(source_id, now.isoformat(), "success", None)
            return True
        except (ValueError, TypeError, AttributeError, OSError, RuntimeError, LookupError,
                OverflowError, ET.ParseError, http.client.HTTPException) as exc:
            # Never log a payload, raw exception message, response body or user data.
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                latest, _ = self._snapshot(source_id)
                if not latest or latest["checked_at"] <= started:
                    self._attempt(source_id, self.clock().isoformat(), "failed", type(exc).__name__)
            return False

    def _attempt(self, source_id, when, outcome, error):
        self.db.execute("""INSERT INTO attempts VALUES(?,?,?,?)
            ON CONFLICT(source_id) DO UPDATE SET attempted_at=excluded.attempted_at,
            outcome=excluded.outcome,error=excluded.error""", (source_id, when, outcome, error))

    def _status(self, source, metadata, records, attempt):
        status = "missing"
        if metadata:
            origin = metadata["checked_at"] if source.url else metadata["upstream_released_at"]
            age = self.clock() - parse_time(origin)
            if (metadata["schema_version"] != SCHEMA_VERSION or metadata["source_id"] != source.id
                    or metadata["mode"] != source.mode or metadata["record_count"] != len(records)
                    or metadata["projection_sha256"] != digest(encode(records).encode())):
                status = "invalid_snapshot"
            elif age < -timedelta(days=1) or age > timedelta(hours=source.max_age_hours):
                status = "stale"
            elif attempt and attempt["outcome"] == "failed":
                status = "refresh_failed"
            else:
                status = "current" if source.url else "reviewed_local"
        elif attempt and attempt["outcome"] == "failed":
            status = "refresh_failed"
        return {"source_id": source.id, "kind": source.kind, "publisher": source.publisher,
                "mode": source.mode, "status": status, "note": source.note,
                "last_attempt": dict(attempt) if attempt else None, "snapshot": metadata}

    def snapshot_view(self, source_id):
        # The runtime wraps all these reads in one read-only transaction.
        source = BY_ID[source_id]
        metadata, records = self._snapshot(source_id)
        attempt = self.db.execute("SELECT attempted_at,outcome,error FROM attempts WHERE source_id=?", (source_id,)).fetchone()
        return self._status(source, metadata, records, attempt), records

    def status(self, source_id):
        return self.snapshot_view(source_id)[0]

    def inventory(self):
        return {"schema_version": SCHEMA_VERSION, "sources": [self.status(s.id) for s in SOURCES],
                "disabled": list(DISABLED)}

    def lookup(self, source_id, reference_id, *, allow_synthetic=False):
        source = BY_ID[source_id]
        metadata, records = self._snapshot(source_id)
        attempt = self.db.execute("SELECT attempted_at,outcome,error FROM attempts WHERE source_id=?", (source_id,)).fetchone()
        status = self._status(source, metadata, records, attempt)
        if source.mode == "synthetic" and not allow_synthetic:
            return {"status": "synthetic_opt_in_required", "source": status, "record": None}
        if status["status"] not in {"current", "reviewed_local"}:
            return {"status": "unavailable", "source": status, "record": None}
        item = next((r for r in records if r["id"] == reference_id), None)
        return {"status": "reference_found" if item else "no_reference_found",
                "source": status, "record": item}
