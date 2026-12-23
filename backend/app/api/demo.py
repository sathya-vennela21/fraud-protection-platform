"""Local synthetic-only integration API. Workspace IDs are NOT authentication."""
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request

from app.core.demo_repository import Conflict, MissingWorkspace
from app.models.workspace import DemoSubmission, IncidentUpdate, Workspace
from app.models.assistance import AnswerInput, AssistanceState
from app.models.recovery import RecoveryState, RecoveryUpdate

router = APIRouter(prefix="/api/v1/demo/workspaces", tags=["local synthetic integration"])


@router.post("", response_model=Workspace, status_code=201)
def create(request: Request):
    return request.app.state.demo_repository.create()


@router.get("/{workspace_id}", response_model=Workspace)
def read(workspace_id: UUID, request: Request):
    try:
        return request.app.state.demo_repository.get(workspace_id)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace not found") from None


@router.post("/{workspace_id}/events", response_model=Workspace)
def submit(workspace_id: UUID, body: DemoSubmission, request: Request):
    try:
        return request.app.state.demo_repository.submit(workspace_id, body)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace not found") from None
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from None
    except ValueError:
        raise HTTPException(422, "Only valid synthetic reports may be submitted") from None


@router.patch("/{workspace_id}/incidents/{incident_id}", response_model=Workspace)
def update(workspace_id: UUID, incident_id: UUID, body: IncidentUpdate, request: Request):
    try:
        return request.app.state.demo_repository.update_incident(workspace_id, incident_id, body)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace or incident not found") from None
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from None

@router.get("/{workspace_id}/assistance/{event_id}", response_model=AssistanceState)
def assistance(workspace_id: UUID, event_id: UUID, request: Request):
    try:
        return request.app.state.demo_repository.assistance(workspace_id,event_id)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace or report not found") from None


@router.post("/{workspace_id}/assistance/{event_id}/answers", response_model=AssistanceState)
def answer(workspace_id: UUID, event_id: UUID, body: AnswerInput, request: Request):
    try:
        return request.app.state.demo_repository.answer(workspace_id,event_id,body)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace or report not found") from None
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from None

@router.get("/{workspace_id}/recovery/{event_id}", response_model=RecoveryState)
def recovery(workspace_id: UUID, event_id: UUID, request: Request):
    try:
        return request.app.state.demo_repository.recovery(workspace_id, event_id)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace or report not found") from None


@router.post("/{workspace_id}/recovery/{event_id}/updates", response_model=RecoveryState)
def update_recovery(workspace_id: UUID, event_id: UUID, body: RecoveryUpdate, request: Request):
    try:
        return request.app.state.demo_repository.update_recovery(workspace_id, event_id, body)
    except MissingWorkspace:
        raise HTTPException(404, "Demo workspace or report not found") from None
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from None
