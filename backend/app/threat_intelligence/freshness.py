"""Check when source licensing, provenance, and freshness claims were last reviewed."""
from datetime import date

from app.threat_intelligence.registry import Source


def stale_sources(sources: dict[str, Source], as_of: date | None = None) -> list[str]:
    today = as_of or date.today()
    stale = []
    for source in sources.values():
        reviewed = date.fromisoformat(source.reviewed_on)
        if (today - reviewed).days > source.review_due_days:
            stale.append(source.source_id)
    return sorted(stale)
