"""Shared SQLite/PostgreSQL lifecycle methods, all mutations under workspace lock.

The deadline is server-side UTC. Revocation is one-way for future intake;
existing records may be reviewed until deletion/expiry.
"""
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.models.privacy import AuditEntry, DeletionReceipt, PrivacyView, WorkspacePrivacy

DEFAULT_RETENTION_DAYS = 30
SWEEP_LIMIT = 50


def utcnow():
    return datetime.now(timezone.utc)


class ExpiredWorkspace(Exception):
    pass


class IntakeWithdrawn(Exception):
    pass


class PrivacyStore:
    def _audit(self, conn, workspace_id, action):
        self.execute(conn, """INSERT INTO demo_privacy_audit
            (workspace_id,audit_id,action,recorded_at) VALUES (?,?,?,?)""",
                     (str(workspace_id), str(uuid4()), action, utcnow().isoformat()))

    def _new_policy(self, conn, workspace_id, action="workspace_created"):
        now = utcnow()
        self.execute(conn, """INSERT INTO demo_workspace_privacy
            (workspace_id,revision,policy_started_at,expires_at,intake_withdrawn_at)
            VALUES (?,0,?,?,NULL)""",
                     (str(workspace_id),now.isoformat(),(now+timedelta(days=DEFAULT_RETENTION_DAYS)).isoformat()))
        self._audit(conn,workspace_id,action)
        return self._policy(conn,workspace_id)

    def _policy(self, conn, workspace_id):
        from app.core.demo_repository import MissingWorkspace
        row = self.execute(conn, """SELECT revision,policy_started_at,expires_at,intake_withdrawn_at
            FROM demo_workspace_privacy WHERE workspace_id=?""",(str(workspace_id),)).fetchone()
        if row is None:
            raise MissingWorkspace()
        policy=WorkspacePrivacy(revision=row[0],policy_started_at=row[1],expires_at=row[2],intake_withdrawn_at=row[3])
        return policy.model_copy(update={"expired":policy.expires_at<=utcnow()})

    @staticmethod
    def _require_intake(workspace):
        if workspace.privacy.intake_withdrawn_at is not None:
            raise IntakeWithdrawn()

    def intake_allowed(self, workspace_id):
        with self.transaction() as conn:
            self._require_intake(self._read(conn,workspace_id))

    def _privacy_view(self, conn, workspace):
        rows=self.execute(conn, """SELECT action,recorded_at FROM demo_privacy_audit
            WHERE workspace_id=? ORDER BY recorded_at DESC,audit_id DESC LIMIT 50""",
                          (str(workspace.workspace_id),)).fetchall()
        return PrivacyView(workspace_id=workspace.workspace_id,privacy=workspace.privacy,
                           workspace_revision=workspace.revision,report_count=len(workspace.events),
                           recent_audit=[AuditEntry(action=row[0],recorded_at=row[1]) for row in rows])

    def privacy(self,workspace_id):
        with self.transaction() as conn:
            return self._privacy_view(conn,self._read(conn,workspace_id,allow_expired=True))

    @staticmethod
    def _expect_revision(workspace, expected):
        from app.core.demo_repository import Conflict
        if workspace.privacy.revision != expected:
            raise Conflict("Privacy settings changed; refresh and retry")

    def withdraw(self,workspace_id,body):
        with self.transaction(write=True) as conn:
            workspace=self._read(conn,workspace_id,lock=True)
            self._expect_revision(workspace,body.expected_privacy_revision)
            if workspace.privacy.intake_withdrawn_at is None:
                self.execute(conn, """UPDATE demo_workspace_privacy SET revision=revision+1,intake_withdrawn_at=?
                    WHERE workspace_id=?""",(utcnow().isoformat(),str(workspace_id)))
                self._audit(conn,workspace_id,"intake_withdrawn")
            return self._privacy_view(conn,self._read(conn,workspace_id))

    def shorten_retention(self,workspace_id,body):
        from app.core.demo_repository import Conflict
        with self.transaction(write=True) as conn:
            workspace=self._read(conn,workspace_id,lock=True)
            self._expect_revision(workspace,body.expected_privacy_revision)
            deadline=utcnow()+timedelta(days=body.days_from_now)
            if deadline >= workspace.privacy.expires_at:
                raise Conflict("Retention may only be shortened")
            self.execute(conn,"UPDATE demo_workspace_privacy SET revision=revision+1,expires_at=? WHERE workspace_id=?",
                         (deadline.isoformat(),str(workspace_id)))
            self._audit(conn,workspace_id,"retention_shortened")
            return self._privacy_view(conn,self._read(conn,workspace_id))

    def _purge(self,conn,workspace_id):
        # SQLite stores connected event content exclusively in the snapshot.
        # The legacy standalone events table is not a connected workspace.
        for table in ("demo_assistance","demo_recovery","demo_alert_feeds","demo_submissions",
                      "demo_privacy_audit","demo_workspace_privacy","demo_workspaces"):
            self.execute(conn,f"DELETE FROM {table} WHERE workspace_id=?",(str(workspace_id),))

    def delete_workspace(self,workspace_id,body):
        from app.core.demo_repository import Conflict
        with self.transaction(write=True) as conn:
            workspace=self._read(conn,workspace_id,lock=True,allow_expired=True)
            self._expect_revision(workspace,body.expected_privacy_revision)
            if body.confirm_workspace_id!=workspace_id or body.expected_workspace_revision!=workspace.revision:
                raise Conflict("Workspace changed or confirmation does not match")
            count=len(workspace.events)
            self._purge(conn,workspace_id)
            # Deliberately no stored tombstone, identifier or receipt.
            return DeletionReceipt(workspace_id=workspace_id,deleted_at=utcnow(),report_count=count)

    def purge_expired(self):
        """Bounded, idempotent owner-scoped maintenance; recheck under the same write lock."""
        from app.core.demo_repository import MissingWorkspace
        from uuid import UUID
        with self.transaction() as conn:
            candidates=self.execute(conn, """SELECT workspace_id FROM demo_workspace_privacy
                WHERE expires_at<=? ORDER BY expires_at,workspace_id LIMIT ?""",
                                    (utcnow().isoformat(),SWEEP_LIMIT)).fetchall()
        removed=0
        for row in candidates:
            workspace_id=UUID(str(row[0]))
            with self.transaction(write=True) as conn:
                try:
                    workspace=self._read(conn,workspace_id,lock=True,allow_expired=True)
                except MissingWorkspace:
                    continue
                if workspace.privacy.expired:
                    self._purge(conn,workspace_id)
                    removed+=1
        return removed
