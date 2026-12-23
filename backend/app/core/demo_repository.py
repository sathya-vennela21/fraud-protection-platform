"""Local SQLite snapshot + idempotency ledger; separate from legacy event intake."""
import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from app.models.workspace import DemoSubmission, IncidentUpdate, Workspace
from app.models.assistance import AnswerInput, AnswerRecord
from app.services.assistance import view
from app.models.recovery import RecoveryRecord, RecoveryUpdate
from app.services.recovery import build as build_recovery
from app.services.normalisation import normalise
from app.services.orchestrator import append_event


class MissingWorkspace(Exception):
    pass


class Conflict(Exception):
    pass


class DemoRepository:
    def __init__(self, path: Path):
        self.path = path

    def connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def initialise(self):
        with closing(self.connect()) as conn, conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS demo_workspaces (
                    workspace_id TEXT PRIMARY KEY, snapshot TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS demo_assistance (
                    workspace_id TEXT NOT NULL REFERENCES demo_workspaces(workspace_id),
                    event_id TEXT NOT NULL,
                    history TEXT NOT NULL,
                    PRIMARY KEY(workspace_id,event_id)
                );
                CREATE TABLE IF NOT EXISTS demo_recovery (
                    workspace_id TEXT NOT NULL REFERENCES demo_workspaces(workspace_id),
                    event_id TEXT NOT NULL,
                    history TEXT NOT NULL,
                    PRIMARY KEY(workspace_id,event_id)
                );
                CREATE TABLE IF NOT EXISTS demo_submissions (
                    workspace_id TEXT NOT NULL REFERENCES demo_workspaces(workspace_id),
                    submission_id TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                    PRIMARY KEY(workspace_id, submission_id)
                );
            """)

    def create(self) -> Workspace:
        workspace = Workspace(workspace_id=uuid4())
        with closing(self.connect()) as conn, conn:
            conn.execute("INSERT INTO demo_workspaces VALUES (?,?)",
                         (str(workspace.workspace_id), workspace.model_dump_json()))
        return workspace

    def _read(self, conn, workspace_id: UUID) -> Workspace:
        row = conn.execute("SELECT snapshot FROM demo_workspaces WHERE workspace_id=?",
                           (str(workspace_id),)).fetchone()
        if row is None:
            raise MissingWorkspace()
        return Workspace.model_validate_json(row[0])

    def get(self, workspace_id: UUID) -> Workspace:
        with closing(self.connect()) as conn:
            return self._read(conn, workspace_id)

    def _save(self, conn, workspace: Workspace):
        conn.execute("UPDATE demo_workspaces SET snapshot=? WHERE workspace_id=?",
                     (workspace.model_dump_json(), str(workspace.workspace_id)))

    def submit(self, workspace_id: UUID, submission: DemoSubmission) -> Workspace:
        if submission.event.collection_method != "synthetic_fixture":
            raise ValueError("Only synthetic fixtures may be submitted")
        canonical = json.dumps(submission.event.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(canonical.encode()).hexdigest()
        with closing(self.connect()) as conn, conn:
            # Serialize concurrent workspace writes; event+assessment+idempotency commit together.
            conn.execute("BEGIN IMMEDIATE")
            workspace = self._read(conn, workspace_id)
            previous = conn.execute("SELECT payload_sha256 FROM demo_submissions WHERE workspace_id=? AND submission_id=?",
                                    (str(workspace_id), str(submission.submission_id))).fetchone()
            if previous:
                if previous[0] != digest:
                    raise Conflict("Submission ID already used for different content")
                return workspace
            if len(workspace.events) >= 50:
                raise Conflict("Workspace is full (50 reports); create a new demo")
            updated = append_event(workspace, normalise(submission.event))
            self._save(conn, updated)
            conn.execute("INSERT INTO demo_submissions VALUES (?,?,?)",
                         (str(workspace_id), str(submission.submission_id), digest))
            return updated

    def update_incident(self, workspace_id: UUID, incident_id: UUID, change: IncidentUpdate) -> Workspace:
        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            workspace = self._read(conn, workspace_id)
            if workspace.revision != change.expected_revision:
                raise Conflict("Workspace changed; refresh and retry")
            case = next((c for c in workspace.incidents if c.incident_id == incident_id), None)
            if case is None:
                raise MissingWorkspace()
            if case.status == change.status:
                return workspace
            changed = case.model_copy(update={"status": change.status, "updated_at": datetime.now(timezone.utc)})
            updated = workspace.model_copy(update={
                "revision": workspace.revision + 1,
                "incidents": [changed if c.incident_id == incident_id else c for c in workspace.incidents],
            })
            self._save(conn, updated)
            return updated

    def _assistance_context(self, conn, workspace_id, event_id):
        workspace = self._read(conn, workspace_id)
        event = next((e for e in workspace.events if e.event_id == event_id), None)
        if event is None:
            raise MissingWorkspace()
        row = conn.execute("SELECT history FROM demo_assistance WHERE workspace_id=? AND event_id=?",
                           (str(workspace_id),str(event_id))).fetchone()
        history = [AnswerRecord.model_validate(a) for a in json.loads(row[0])] if row else []
        return workspace, event, history

    def assistance(self, workspace_id: UUID, event_id: UUID):
        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN")
            return view(*self._assistance_context(conn, workspace_id, event_id))

    def answer(self, workspace_id: UUID, event_id: UUID, body: AnswerInput):
        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            workspace,event,history = self._assistance_context(conn, workspace_id, event_id)
            state = view(workspace,event,history)
            prior = next((a for a in history if a.answer_id == body.answer_id),None)
            if prior:
                if prior.question_id != body.question_id or prior.choice != body.choice:
                    raise Conflict("Answer ID already used for different content")
                return state
            if state.revision != body.expected_revision:
                raise Conflict("Assistance changed; refresh and retry")
            allowed = {a.question_id for a in state.answers}
            if state.question:
                allowed.add(state.question.question_id)
            if body.question_id not in allowed:
                raise Conflict("Answer the current question first")
            if len(history) >= 30:
                raise Conflict("Demo assistance answer history limit reached")
            history.append(AnswerRecord(answer_id=body.answer_id,question_id=body.question_id,
                                        choice=body.choice,recorded_at=datetime.now(timezone.utc)))
            conn.execute("""INSERT INTO demo_assistance VALUES (?,?,?)
                ON CONFLICT(workspace_id,event_id) DO UPDATE SET history=excluded.history""",
                (str(workspace_id),str(event_id),json.dumps([a.model_dump(mode="json") for a in history])))
            return view(workspace,event,history)

    def _recovery_context(self, conn, workspace_id, event_id):
        workspace, event, answers = self._assistance_context(conn, workspace_id, event_id)
        assistance = view(workspace, event, answers)
        row = conn.execute("SELECT history FROM demo_recovery WHERE workspace_id=? AND event_id=?",
                           (str(workspace_id), str(event_id))).fetchone()
        history = [RecoveryRecord.model_validate(r) for r in json.loads(row[0])] if row else []
        return workspace, event, assistance, history

    def recovery(self, workspace_id: UUID, event_id: UUID):
        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN")
            return build_recovery(*self._recovery_context(conn, workspace_id, event_id))

    def update_recovery(self, workspace_id: UUID, event_id: UUID, body: RecoveryUpdate):
        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            workspace, event, assistance, history = self._recovery_context(conn, workspace_id, event_id)
            state = build_recovery(workspace, event, assistance, history)
            prior = next((r for r in history if r.update_id == body.update_id), None)
            if prior:
                if prior.change != body.change:
                    raise Conflict("Recovery update ID already used for different content")
                return state
            if (body.expected_revision != state.revision or
                body.expected_workspace_revision != state.workspace_revision or
                body.expected_assistance_revision != state.assistance_revision):
                raise Conflict("Recovery context changed; refresh and retry")
            change = body.change
            if change.kind == "evidence" and change.event_id not in {e.event_id for e in state.evidence}:
                raise MissingWorkspace()
            if change.kind == "step" and change.step_id not in {s.step_id for s in state.steps}:
                raise Conflict("Recovery step is not currently applicable")
            if len(history) >= 250:
                raise Conflict("Demo recovery history limit reached")
            history.append(RecoveryRecord(update_id=body.update_id, change=change,
                                          recorded_at=datetime.now(timezone.utc)))
            conn.execute("""INSERT INTO demo_recovery VALUES (?,?,?)
                ON CONFLICT(workspace_id,event_id) DO UPDATE SET history=excluded.history""",
                (str(workspace_id), str(event_id), json.dumps([r.model_dump(mode="json") for r in history])))
            return build_recovery(workspace, event, assistance, history)
