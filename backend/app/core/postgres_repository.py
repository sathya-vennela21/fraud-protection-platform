"""Protected local PostgreSQL adapter. Runtime DB role is never a client credential."""
from contextlib import contextmanager
from uuid import UUID
from pathlib import Path

from app.core.demo_repository import DemoRepository

TABLES = ("events", "network_observations", "indicators", "demo_workspaces",
          "demo_workspace_events", "demo_submissions", "demo_assistance", "demo_recovery", "demo_alert_feeds",
          "demo_workspace_privacy", "demo_privacy_audit")


class PostgresRepository(DemoRepository):
    def __init__(self, dsn: str, owner_id: UUID, intelligence_path: Path | None = None):
        self.dsn = dsn
        self.owner_id = owner_id
        self.intelligence_path = intelligence_path

    @staticmethod
    def check(dsn):
        """Fail startup if migrations or minimum runtime-role isolation are missing."""
        import psycopg
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            role = conn.execute("""SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication
                FROM pg_roles WHERE rolname=current_user""").fetchone()
            if not role or any(role):
                raise RuntimeError("Protected database requires a restricted runtime role")
            if conn.execute("SELECT has_schema_privilege(current_user,'fraud','CREATE')").fetchone()[0]:
                raise RuntimeError("Runtime role must not create objects in the fraud schema")
            rows = conn.execute("""SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
                pg_has_role(c.relowner, 'MEMBER')
                FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='fraud' AND c.relname::text = ANY(%s) AND c.relkind='r'""",
                (list(TABLES),)).fetchall()
            if len(rows) != len(TABLES) or any(not enabled or not forced or owner_member for _,enabled,forced,owner_member in rows):
                raise RuntimeError("Protected database migrations or RLS configuration missing")
            # Check roles reachable via SET ROLE as well; do not allow an elevated role.
            elevated = conn.execute("""SELECT EXISTS(SELECT 1 FROM pg_roles
                WHERE (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
                AND pg_has_role(oid, 'MEMBER'))""").fetchone()[0]
            if elevated:
                raise RuntimeError("Runtime role can assume an elevated database role")
            policies = conn.execute("""SELECT tablename, count(*) FROM pg_policies
                WHERE schemaname='fraud' AND tablename::text = ANY(%s) GROUP BY tablename""",
                (list(TABLES),)).fetchall()
            if len(policies) != len(TABLES) or any(count != 1 for _,count in policies):
                raise RuntimeError("Expected exactly one owner policy on each protected table")
            for table in TABLES:
                qualified = "fraud." + table
                if conn.execute("SELECT has_table_privilege(current_user,%s,'DELETE,TRUNCATE,TRIGGER')",
                                (qualified,)).fetchone()[0]:
                    raise RuntimeError("Runtime role has unnecessary destructive privileges")
                if table in ("events", "network_observations", "indicators", "demo_workspace_events", "demo_submissions", "demo_privacy_audit"):
                    if conn.execute("SELECT has_any_column_privilege(current_user,%s,'UPDATE')",
                                    (qualified,)).fetchone()[0]:
                        raise RuntimeError("Runtime role can rewrite immutable observations or ledger keys")
            for column in ("owner_id","workspace_id","policy_started_at"):
                if conn.execute("SELECT has_column_privilege(current_user,'fraud.demo_workspace_privacy',%s,'UPDATE')",
                                (column,)).fetchone()[0]:
                    raise RuntimeError("Runtime role can rewrite immutable privacy policy identity")
            capability=conn.execute("""SELECT p.prosecdef, pg_has_role(p.proowner,'MEMBER'),
                has_function_privilege(current_user,p.oid,'EXECUTE'),
                EXISTS(SELECT 1 FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) acl
                       WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE')
                FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                WHERE n.nspname='fraud' AND p.proname='purge_demo_workspace'
                  AND p.oid=to_regprocedure('fraud.purge_demo_workspace(uuid)')""").fetchone()
            if capability != (True,False,True,False):
                raise RuntimeError("Restricted workspace deletion capability missing or misconfigured")
            # No owner context must mean no rows visible, even with a session default.
            conn.execute("SELECT set_config('app.owner_id', '', true)")
            for table in TABLES:  # fixed internal names only
                if conn.execute(f"SELECT EXISTS(SELECT 1 FROM fraud.{table})").fetchone()[0]:
                    raise RuntimeError("Protected database exposes rows without an owner scope")

    @contextmanager
    def transaction(self, write=False):
        import psycopg
        # Fresh connection and transaction-local scope; no session state reuse.
        with psycopg.connect(self.dsn, connect_timeout=5) as conn:
            if not write:
                conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            conn.execute("SET LOCAL search_path TO fraud, pg_catalog")
            conn.execute("SET LOCAL row_security TO on")
            conn.execute("SET LOCAL statement_timeout TO '10s'")
            conn.execute("SET LOCAL lock_timeout TO '5s'")
            conn.execute("SELECT set_config('app.owner_id', %s, true)", (str(self.owner_id),))
            yield conn

    def execute(self, conn, sql, args=()):
        # Only fixed SQL statements from shared repository; values stay bound.
        return conn.execute(sql.replace("?", "%s"), args)

    def lock_clause(self, lock):
        return " FOR UPDATE" if lock else ""

    def persist_event(self, conn, workspace_id, event):
        from psycopg.types.json import Jsonb
        owner = self.owner_id
        eid = event.event_id
        conn.execute("""INSERT INTO fraud.events
            (owner_id,event_id,schema_version,event_type,source,occurred_at,occurrence_offset,captured_at,
             ingested_at,context,collection_method,verification_status,consent_to_store,risk_score,incident_id)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (owner,eid,event.schema_version,event.event_type,Jsonb(event.source.model_dump(mode="json")),
             event.occurred_at,event.occurrence_offset,event.captured_at,event.ingested_at,
             Jsonb(event.context.model_dump(mode="json")),event.collection_method,
             event.verification_status,event.consent_to_store,event.risk_score,event.incident_id))
        for i, obs in enumerate(event.network):
            conn.execute("""INSERT INTO fraud.network_observations
                (owner_id,event_id,ordinal,role,ip,port,protocol,observed_at,origin)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (owner,eid,i,obs.role,obs.ip,obs.port,obs.protocol,obs.observed_at,obs.origin))
        for i, indicator in enumerate(event.indicators):
            conn.execute("""INSERT INTO fraud.indicators
                (owner_id,event_id,ordinal,kind,value,field_path,provenance,role)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (owner,eid,i,indicator.kind,indicator.value,indicator.field_path,indicator.provenance,indicator.role))
        conn.execute("""INSERT INTO fraud.demo_workspace_events (owner_id,workspace_id,event_id)
            VALUES (%s,%s,%s)""", (owner,workspace_id,eid))

    def _purge(self,conn,workspace_id):
        from app.core.demo_repository import MissingWorkspace
        removed=conn.execute("SELECT fraud.purge_demo_workspace(%s)",(workspace_id,)).fetchone()[0]
        if not removed:
            raise MissingWorkspace()
