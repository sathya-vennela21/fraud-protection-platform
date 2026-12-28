"""Read-only bounded catalog view for assessments; no network or provisioning."""
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import sqlite3

from app.models.enrichment import CatalogSource, ReferenceSnapshot
from .catalog import Catalog, utc_now
from .sources import SOURCES, Source

USABLE = {"current", "reviewed_local"}
MAX_CATALOG_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class RuntimeCatalog:
    state: str
    assessed_at: datetime | None
    sources: dict
    records: dict


def source_status(source: Source, status, *, snapshot=None, attempted_at=None):
    return CatalogSource(source_id=source.id, publisher=source.publisher, mode=source.mode,
                         status=status, source_url=source.url, terms_url=source.terms_url,
                         snapshot=snapshot, last_attempted_at=attempted_at)


def unavailable(state, assessed_at=None):
    status = "missing" if state == "not_provisioned" else "catalog_unavailable"
    return RuntimeCatalog(state, assessed_at, {s.id: source_status(s, status) for s in SOURCES}, {})


def read_catalog(path: Path | None, *, clock=utc_now):
    if path is None:
        return unavailable("not_provisioned")
    now = clock()
    try:
        path = Path(path)
        if not path.exists():
            return unavailable("not_provisioned")
        if not path.is_file() or path.stat().st_size > MAX_CATALOG_BYTES:
            return unavailable("unavailable", now)
        statuses, indexes = {}, {}
        with Catalog(path, clock=lambda: now, read_only=True) as catalog:
            catalog.db.execute("BEGIN")
            for source in SOURCES:
                try:
                    info, rows = catalog.snapshot_view(source.id)
                    metadata = info["snapshot"]
                    state = info["status"]
                    attempt = info["last_attempt"]
                    # Validate/projection-check before allowing a cached source to supply references.
                    if state == "invalid_snapshot":
                        raise ValueError("invalid snapshot")
                    snapshot = None
                    if metadata:
                        if (metadata["source_url"] != source.url or metadata["terms_url"] != source.terms_url
                                or metadata["publisher"] != source.publisher or metadata["license"] != source.license_text()):
                            raise ValueError("source metadata outside the reviewed policy")
                        snapshot = ReferenceSnapshot(**{k: metadata[k] for k in ReferenceSnapshot.model_fields})
                    if state in USABLE:
                        if not attempt or attempt["outcome"] != "success":
                            raise ValueError("missing successful refresh")
                        # Record IDs are bounded and names validated by ingestion; recheck the
                        # shape before use, and verify uniqueness without indexing unneeded content.
                        index = {}
                        for row in rows:
                            rid, name = row["id"], row["name"]
                            if (not isinstance(rid, str) or not 1 <= len(rid) <= 64
                                    or not isinstance(name, str) or not 1 <= len(name) <= 256
                                    or any(ord(ch) < 32 or ord(ch) == 127 for ch in rid + name)
                                    or rid in index or not isinstance(row["attributes"], dict)):
                                raise ValueError("invalid record projection")
                            index[rid] = row
                        indexes[source.id] = index
                    statuses[source.id] = source_status(source, state, snapshot=snapshot,
                                                         attempted_at=attempt["attempted_at"] if attempt else None)
                except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                    indexes.pop(source.id, None)
                    statuses[source.id] = source_status(source, "invalid_snapshot")
        count = len(indexes)
        return RuntimeCatalog("ready" if count == len(SOURCES) else "partial" if count else "unavailable",
                              now, statuses, indexes)
    except (OSError, sqlite3.Error, ValueError):
        # Catalog data is optional: continue the existing protective workflow.
        # No exception detail, local path or arbitrary DB data is exposed.
        return unavailable("unavailable", now)
