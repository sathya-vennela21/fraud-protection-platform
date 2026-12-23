"""Synthetic integration API; protected mode requires an owner-scoped bearer token."""
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from app.core.access import ScopedRepository

from app.core.demo_repository import Conflict, MissingWorkspace
from app.models.workspace import DemoSubmission, IncidentUpdate, Workspace
from app.models.assistance import AnswerInput, AssistanceState
from app.models.recovery import RecoveryState, RecoveryUpdate
from app.models.alerts import AlertFeed, AlertAcknowledgement

router = APIRouter(prefix="/api/v1/demo/workspaces", tags=["synthetic integration"])
config_router = APIRouter(prefix="/api/v1/demo", tags=["synthetic integration"])


@config_router.get("/config")
def config(request: Request):
    mode = request.app.state.access.mode
    return {"mode": mode, "persistence": "postgresql" if mode == "protected" else "sqlite",
            "token_required": mode == "protected"}


@router.post("", response_model=Workspace, status_code=201)
def create(repo: ScopedRepository):
    return repo.create()


@router.get("/{workspace_id}", response_model=Workspace)
def read(workspace_id: UUID, repo: ScopedRepository):
    try:
        return repo.get(workspace_id)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace not found") from None


@router.post("/{workspace_id}/events", response_model=Workspace)
def submit(workspace_id: UUID, body: DemoSubmission, repo: ScopedRepository):
    try:
        return repo.submit(workspace_id, body)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace not found") from None
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from None
    except ValueError:
        raise HTTPException(422, "Only valid synthetic reports may be submitted") from None


@router.patch("/{workspace_id}/incidents/{incident_id}", response_model=Workspace)
def update(workspace_id: UUID, incident_id: UUID, body: IncidentUpdate, repo: ScopedRepository):
    try:
        return repo.update_incident(workspace_id, incident_id, body)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace or incident not found") from None
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from None

@router.get("/{workspace_id}/assistance/{event_id}", response_model=AssistanceState)
def assistance(workspace_id: UUID, event_id: UUID, repo: ScopedRepository):
    try:
        return repo.assistance(workspace_id,event_id)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace or report not found") from None


@router.post("/{workspace_id}/assistance/{event_id}/answers", response_model=AssistanceState)
def answer(workspace_id: UUID, event_id: UUID, body: AnswerInput, repo: ScopedRepository):
    try:
        return repo.answer(workspace_id,event_id,body)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace or report not found") from None
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from None

@router.get("/{workspace_id}/recovery/{event_id}", response_model=RecoveryState)
def recovery(workspace_id: UUID, event_id: UUID, repo: ScopedRepository):
    try:
        return repo.recovery(workspace_id, event_id)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace or report not found") from None


@router.post("/{workspace_id}/recovery/{event_id}/updates", response_model=RecoveryState)
def update_recovery(workspace_id: UUID, event_id: UUID, body: RecoveryUpdate, repo: ScopedRepository):
    try:
        return repo.update_recovery(workspace_id, event_id, body)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace or report not found") from None
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from None

@router.get("/{workspace_id}/alerts", response_model=AlertFeed)
def alerts(workspace_id: UUID, repo: ScopedRepository):
    try:
        return repo.alerts(workspace_id)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace not found") from None


@router.post("/{workspace_id}/alerts/{alert_id}/acknowledge", response_model=AlertFeed)
def acknowledge(workspace_id: UUID, alert_id: UUID, body: AlertAcknowledgement, repo: ScopedRepository):
    try:
        return repo.acknowledge_alert(workspace_id, alert_id, body)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace or alert not found") from None
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from None
