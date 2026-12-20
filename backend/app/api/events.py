from uuid import UUID
from fastapi import APIRouter, HTTPException, Request, status
from app.models.event import EventRecord, EventSubmission
from app.services.normalisation import normalise

router = APIRouter(prefix="/api/v1/events", tags=["events"])


@router.post("", response_model=EventRecord, status_code=status.HTTP_201_CREATED)
def ingest_event(submission: EventSubmission, request: Request):
    event = normalise(submission)
    request.app.state.repository.save(event)
    return event


@router.get("/{event_id}", response_model=EventRecord)
def get_event(event_id: UUID, request: Request):
    event = request.app.state.repository.get(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return event
