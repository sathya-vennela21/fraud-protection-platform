"""Bounded local demo workspace and candidate incident records."""
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, Field

from app.models.event import EventRecord, EventSubmission, StrictModel
from app.models.investigation import InvestigationAssessment, Priority
from app.models.privacy import WorkspacePrivacy

IncidentStatus = Literal["candidate", "reviewed", "closed"]


class DemoSubmission(StrictModel):
    submission_id: UUID
    event: EventSubmission


class Incident(StrictModel):
    incident_id: UUID
    status: IncidentStatus = "candidate"
    verdict: Literal["unverified"] = "unverified"
    event_ids: list[UUID]
    priority: Priority
    created_at: AwareDatetime
    updated_at: AwareDatetime
    superseded_ids: list[UUID] = Field(default_factory=list)


class Workspace(StrictModel):
    workspace_id: UUID
    mode: Literal["synthetic_demo"] = "synthetic_demo"
    revision: int = Field(default=0, ge=0)
    privacy: WorkspacePrivacy | None = Field(default=None, exclude_if=lambda value: value is None)
    events: list[EventRecord] = Field(default_factory=list)
    assessment: InvestigationAssessment | None = None
    incidents: list[Incident] = Field(default_factory=list)


class IncidentUpdate(StrictModel):
    status: Literal["reviewed", "closed", "candidate"]
    expected_revision: int = Field(ge=0)
