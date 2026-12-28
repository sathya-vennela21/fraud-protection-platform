"""Explicitly selected synthetic records only; no user-scoped search or mutation yet."""
from fastapi import APIRouter, HTTPException, Request

from app.models.investigation import InvestigationAssessment, InvestigationRequest
from app.services.investigation import assess
from app.intelligence.runtime import read_catalog

router = APIRouter(prefix="/api/v1/investigations", tags=["investigations"])


@router.post("/assess", response_model=InvestigationAssessment)
def assess_selection(body: InvestigationRequest, request: Request):
    events = []
    for event_id in body.event_ids:
        event = request.app.state.repository.get(event_id)
        # The demo has no user ownership/auth; never expose manual records here.
        # This is not a substitute for production authorization.
        if event is None or event.collection_method != "synthetic_fixture":
            raise HTTPException(status_code=404, detail="Synthetic event selection not found")
        events.append(event)
    return assess(events, read_catalog(request.app.state.intelligence_path))
