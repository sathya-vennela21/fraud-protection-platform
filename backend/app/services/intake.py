"""Stateless short-lived review binding, not user authentication."""
import hashlib
import hmac
import json
import time
from datetime import datetime, timezone
from uuid import UUID

from app.models.intake import IntakeDraft, IntakePreview
from app.services.normalisation import extract_indicators

TTL_SECONDS = 600


def _signature(secret: bytes, workspace_id: UUID, draft: IntakeDraft, expiry: int) -> str:
    # Workspace, client, submission ID, normalized metadata, and expiry are bound.
    canonical = json.dumps({"workspace": str(workspace_id), "draft": draft.model_dump(mode="json"),
                            "expires": expiry, "purpose": "ce15-intake-v1"},
                           sort_keys=True, separators=(",", ":"))
    return hmac.new(secret, canonical.encode(), hashlib.sha256).hexdigest()


def preview(secret: bytes, workspace_id: UUID, draft: IntakeDraft) -> IntakePreview:
    expiry = int(time.time()) + TTL_SECONDS
    # Use the same pure extraction as ingestion without creating an EventRecord
    # or manufacturing a consent-bearing EventSubmission.
    return IntakePreview(draft=draft, indicators=extract_indicators(draft.source, draft.network, draft.context),
                         occurred_at_utc=draft.occurred_at.astimezone(timezone.utc),
                         occurrence_offset=draft.occurred_at.strftime("%z"),
                         preview_token=f"{expiry}.{_signature(secret, workspace_id, draft, expiry)}",
                         expires_at=datetime.fromtimestamp(expiry, timezone.utc))


def approved(secret: bytes, workspace_id: UUID, draft: IntakeDraft, token: str) -> bool:
    try:
        timestamp, signature = token.split(".")
        if not timestamp.isascii() or not timestamp.isdecimal() or len(timestamp) > 12:
            return False
        expiry = int(timestamp)
        if not int(time.time()) < expiry <= int(time.time()) + TTL_SECONDS:
            return False
        return hmac.compare_digest(signature, _signature(secret, workspace_id, draft, expiry))
    except (TypeError, ValueError):
        return False
