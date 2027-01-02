"""Shared transactional workspace workflow; SQLite is the local demo adapter."""
import hashlib
import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from app.core.privacy import PrivacyStore, ExpiredWorkspace
from app.models.event import IntakeProvenance
from app.models.workspace import DemoSubmission, IncidentUpdate, Workspace
from app.models.assistance import AnswerInput, AnswerRecord
from app.services.assistance import view
from app.models.recovery import RecoveryRecord, RecoveryUpdate
from app.services.recovery import build as build_recovery
from app.services.normalisation import normalise
from app.services.orchestrator import append_event
from app.intelligence.runtime import read_catalog
from app.models.alerts import AlertFeed, AlertAcknowledgement
from app.services.alerts import after_event, after_answer


class MissingWorkspace(Exception):
    pass


class Conflict(Exception):
    pass


class DemoRepository(PrivacyStore):
    def __init__(self, path: Path, intelligence_path: Path | None = None):
        self.path = path
        self.intelligence_path = intelligence_path

    def connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA secure_delete=ON")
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
                CREATE TABLE IF NOT EXISTS demo_alert_feeds (
                    workspace_id TEXT PRIMARY KEY REFERENCES demo_workspaces(workspace_id),
                    feed TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS demo_submissions (
                    workspace_id TEXT NOT NULL REFERENCES demo_workspaces(workspace_id),
                    submission_id TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                    PRIMARY KEY(workspace_id, submission_id)
                );
                CREATE TABLE IF NOT EXISTS demo_workspace_privacy (
                    workspace_id TEXT PRIMARY KEY REFERENCES demo_workspaces(workspace_id),
                    revision INTEGER NOT NULL CHECK (revision>=0),
                    policy_started_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    intake_withdrawn_at TEXT
                );
                CREATE INDEX IF NOT EXISTS ix_demo_privacy_expiry ON demo_workspace_privacy(expires_at);
                CREATE TABLE IF NOT EXISTS demo_privacy_audit (
                    workspace_id TEXT NOT NULL REFERENCES demo_workspaces(workspace_id),
                    audit_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    PRIMARY KEY(workspace_id,audit_id)
                );
                CREATE INDEX IF NOT EXISTS ix_demo_audit_time ON demo_privacy_audit(workspace_id,recorded_at);
            """)
            # Establish a policy for old demo workspaces at migration time;
            # do not invent a historical creation timestamp.
            conn.execute("BEGIN IMMEDIATE")
            for row in conn.execute("""SELECT workspace_id FROM demo_workspaces w WHERE NOT EXISTS
                (SELECT 1 FROM demo_workspace_privacy p WHERE p.workspace_id=w.workspace_id)""").fetchall():
                self._new_policy(conn,row[0],"workspace_migrated")

    @contextmanager
    def transaction(self, write=False):
        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield conn

    def execute(self, conn, sql, args=()):
        return conn.execute(sql, args)

    def lock_clause(self, lock):
        # BEGIN IMMEDIATE already serializes SQLite writes.
        return ""

    def persist_event(self, conn, workspace_id, event):
        # SQLite keeps the event in the same atomic workspace snapshot.
        pass

    def create(self) -> Workspace:
        workspace = Workspace(workspace_id=uuid4())
        with self.transaction(write=True) as conn:
            self.execute(conn, "INSERT INTO demo_workspaces (workspace_id,snapshot) VALUES (?,?)",
                         (str(workspace.workspace_id), workspace.model_dump_json()))
            policy=self._new_policy(conn,workspace.workspace_id)
        return workspace.model_copy(update={"privacy":policy})

    def _read(self, conn, workspace_id: UUID, lock=False, allow_expired=False) -> Workspace:
        row = self.execute(conn, "SELECT snapshot FROM demo_workspaces WHERE workspace_id=?" + self.lock_clause(lock),
                           (str(workspace_id),)).fetchone()
        if row is None:
            raise MissingWorkspace()
        policy=self._policy(conn,workspace_id)
        if policy.expired and not allow_expired:
            raise ExpiredWorkspace()
        return Workspace.model_validate_json(row[0]).model_copy(update={"privacy":policy})

    def get(self, workspace_id: UUID) -> Workspace:
        with self.transaction() as conn:
            return self._read(conn, workspace_id)

    def _save(self, conn, workspace: Workspace):
        self.execute(conn, "UPDATE demo_workspaces SET snapshot=? WHERE workspace_id=?",
                     (workspace.model_dump_json(exclude={"privacy"}), str(workspace.workspace_id)))

    def submit(self, workspace_id: UUID, submission: DemoSubmission, intake: IntakeProvenance | None = None) -> Workspace:
        if submission.event.collection_method != "synthetic_fixture":
            raise ValueError("Only synthetic fixtures may be submitted")
        payload = submission.event.model_dump(mode="json")
        # Legacy ledger digests remain byte-compatible; reviewed intake is a
        # distinct provenance-bound submission purpose.
        if intake is not None:
            payload = {"event": payload, "intake": intake.model_dump(mode="json")}
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(canonical.encode()).hexdigest()
        with self.transaction(write=True) as conn:
            # Lock before reading so retries, records and investigation commit together.
            workspace = self._read(conn, workspace_id, lock=True)
            self._require_intake(workspace)
            previous = self.execute(conn, "SELECT payload_sha256 FROM demo_submissions WHERE workspace_id=? AND submission_id=?",
                                    (str(workspace_id), str(submission.submission_id))).fetchone()
            if previous:
                if previous[0] != digest:
                    raise Conflict("Submission ID already used for different content")
                return workspace
            if len(workspace.events) >= 50:
                raise Conflict("Workspace is full (50 reports); create a new demo")
            event = normalise(submission.event, intake)
            updated = append_event(workspace, event, read_catalog(self.intelligence_path))
            self.persist_event(conn, workspace_id, event)
            self._save(conn, updated)
            feed = self._alert_feed(conn, workspace_id)
            self._save_alert_feed(conn, feed, after_event(feed, updated, event))
            self.execute(conn, "INSERT INTO demo_submissions (workspace_id,submission_id,payload_sha256) VALUES (?,?,?)",
                         (str(workspace_id), str(submission.submission_id), digest))
            self._audit(conn,workspace_id,"report_accepted")
            return updated

    def update_incident(self, workspace_id: UUID, incident_id: UUID, change: IncidentUpdate) -> Workspace:
        with self.transaction(write=True) as conn:
            workspace = self._read(conn, workspace_id, lock=True)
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
            self._audit(conn,workspace_id,"incident_updated")
            return updated

    def _assistance_context(self, conn, workspace_id, event_id, lock=False):
        workspace = self._read(conn, workspace_id, lock=lock)
        event = next((e for e in workspace.events if e.event_id == event_id), None)
        if event is None:
            raise MissingWorkspace()
        row = self.execute(conn, "SELECT history FROM demo_assistance WHERE workspace_id=? AND event_id=?",
                           (str(workspace_id),str(event_id))).fetchone()
        history = [AnswerRecord.model_validate(a) for a in json.loads(row[0])] if row else []
        return workspace, event, history

    def assistance(self, workspace_id: UUID, event_id: UUID):
        with self.transaction() as conn:
            return view(*self._assistance_context(conn, workspace_id, event_id))

    def answer(self, workspace_id: UUID, event_id: UUID, body: AnswerInput):
        with self.transaction(write=True) as conn:
            workspace,event,history = self._assistance_context(conn, workspace_id, event_id, lock=True)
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
            self.execute(conn, """INSERT INTO demo_assistance (workspace_id,event_id,history) VALUES (?,?,?)
                ON CONFLICT(workspace_id,event_id) DO UPDATE SET history=excluded.history""",
                (str(workspace_id),str(event_id),json.dumps([a.model_dump(mode="json") for a in history])))
            feed = self._alert_feed(conn, workspace_id)
            self._save_alert_feed(conn, feed, after_answer(feed, workspace, event, history[-1]))
            self._audit(conn,workspace_id,"assistance_answered")
            return view(workspace,event,history)

    def _recovery_context(self, conn, workspace_id, event_id, lock=False):
        workspace, event, answers = self._assistance_context(conn, workspace_id, event_id, lock=lock)
        assistance = view(workspace, event, answers)
        row = self.execute(conn, "SELECT history FROM demo_recovery WHERE workspace_id=? AND event_id=?",
                           (str(workspace_id), str(event_id))).fetchone()
        history = [RecoveryRecord.model_validate(r) for r in json.loads(row[0])] if row else []
        return workspace, event, assistance, history

    def recovery(self, workspace_id: UUID, event_id: UUID):
        with self.transaction() as conn:
            return build_recovery(*self._recovery_context(conn, workspace_id, event_id))

    def update_recovery(self, workspace_id: UUID, event_id: UUID, body: RecoveryUpdate):
        with self.transaction(write=True) as conn:
            workspace, event, assistance, history = self._recovery_context(conn, workspace_id, event_id, lock=True)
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
            self.execute(conn, """INSERT INTO demo_recovery (workspace_id,event_id,history) VALUES (?,?,?)
                ON CONFLICT(workspace_id,event_id) DO UPDATE SET history=excluded.history""",
                (str(workspace_id), str(event_id), json.dumps([r.model_dump(mode="json") for r in history])))
            self._audit(conn,workspace_id,"recovery_updated")
            return build_recovery(workspace, event, assistance, history)

    def _alert_feed(self, conn, workspace_id):
        row = self.execute(conn, "SELECT feed FROM demo_alert_feeds WHERE workspace_id=?", (str(workspace_id),)).fetchone()
        return AlertFeed.model_validate_json(row[0]) if row else AlertFeed(workspace_id=workspace_id)

    def _save_alert_feed(self, conn, before, after):
        if before == after:
            return
        self.execute(conn, """INSERT INTO demo_alert_feeds (workspace_id,feed) VALUES (?,?)
            ON CONFLICT(workspace_id) DO UPDATE SET feed=excluded.feed""",
            (str(after.workspace_id), after.model_dump_json()))

    def alerts(self, workspace_id: UUID):
        with self.transaction() as conn:
            self._read(conn, workspace_id)
            return self._alert_feed(conn, workspace_id)

    def acknowledge_alert(self, workspace_id: UUID, alert_id: UUID, body: AlertAcknowledgement):
        with self.transaction(write=True) as conn:
            self._read(conn, workspace_id, lock=True)
            feed = self._alert_feed(conn, workspace_id)
            alert = next((a for a in feed.alerts if a.alert_id == alert_id), None)
            if alert is None:
                raise MissingWorkspace()
            if alert.acknowledged_at is not None:
                return feed
            if alert.withdrawn_at is not None:
                raise Conflict("Alert was withdrawn; refresh")
            if feed.revision != body.expected_revision:
                raise Conflict("Alert feed changed; refresh and retry")
            updated = feed.model_copy(update={"revision":feed.revision+1, "alerts":[
                a.model_copy(update={"acknowledged_at":datetime.now(timezone.utc)}) if a.alert_id == alert_id else a
                for a in feed.alerts
            ]})
            self._save_alert_feed(conn, feed, updated)
            self._audit(conn,workspace_id,"alert_acknowledged")
            return updated
