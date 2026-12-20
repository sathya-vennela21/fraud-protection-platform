"""SQLite is a local Day 1 adapter; the production plan uses PostgreSQL."""
import sqlite3
from contextlib import closing
from pathlib import Path
from uuid import UUID
from app.models.event import EventRecord


class EventRepository:
    def __init__(self, path: Path):
        self.path = path

    def initialise(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                payload TEXT NOT NULL
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS ix_events_time ON events(occurred_at)")

    def save(self, event: EventRecord):
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute(
                "INSERT INTO events VALUES (?, ?, ?, ?, ?)",
                (str(event.event_id), event.event_type, event.occurred_at.isoformat(),
                 event.ingested_at.isoformat(), event.model_dump_json()),
            )

    def get(self, event_id: UUID) -> EventRecord | None:
        with closing(sqlite3.connect(self.path)) as conn:
            row = conn.execute("SELECT payload FROM events WHERE event_id=?", (str(event_id),)).fetchone()
        return EventRecord.model_validate_json(row[0]) if row else None
