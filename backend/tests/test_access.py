"""Fail-closed token configuration, route authorization, local-mode compatibility."""
import hashlib
import json
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from app.core.access import AccessConfig
from app.core.postgres_repository import PostgresRepository
from app.main import create_app

BASE = "/api/v1/demo/workspaces"


class AccessTests(unittest.TestCase):
    def setUp(self):
        self.token = secrets.token_urlsafe(32)
        self.owner = uuid4()
        self.digest = hashlib.sha256(self.token.encode()).hexdigest()
        self.config = AccessConfig("protected","test-dsn",((self.digest,self.owner),))

    def test_digest_only_and_exact_token_format(self):
        self.assertEqual(self.config.authenticate(self.token),self.owner)
        self.assertIsNone(self.config.authenticate(self.token+"x"))
        self.assertIsNone(self.config.authenticate("wrong\r\n"))
        self.assertIsNone(self.config.authenticate("短"*43))

    def test_env_configuration_fails_closed(self):
        with patch.dict(os.environ,{"FRAUD_MODE":"protected"},clear=True):
            with self.assertRaises(RuntimeError): AccessConfig.from_env()
        with patch.dict(os.environ,{"FRAUD_DATABASE_URL":"unexpected"},clear=True):
            with self.assertRaises(RuntimeError): AccessConfig.from_env()
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/"digests.json"
            with patch.dict(os.environ,{"FRAUD_MODE":"protected","FRAUD_DATABASE_URL":"test","FRAUD_TOKEN_FILE":str(file)},clear=True):
                file.write_text(json.dumps({self.digest:str(self.owner)}))
                self.assertEqual(AccessConfig.from_env().authenticate(self.token),self.owner)
                for content in ('{}','{"raw-token":"not-owner"}',
                                '{"'+self.digest+'":"'+str(self.owner)+'","'+self.digest+'":"'+str(uuid4())+'"}'):
                    file.write_text(content)
                    with self.assertRaises(RuntimeError): AccessConfig.from_env()

    def test_protected_denies_before_repository_and_disables_legacy(self):
        with patch.object(PostgresRepository,"check"), patch("app.core.access.PostgresRepository") as repo:
            with TestClient(create_app(access=self.config)) as client:
                self.assertTrue(client.get("/api/v1/demo/config").json()["token_required"])
                for headers in ({},{"Authorization":"Bearer wrong"},{"Authorization":"Basic "+self.token},
                                {"Authorization":"Bearer "+secrets.token_urlsafe(32)}):
                    self.assertEqual(client.post(BASE,headers=headers).status_code,401)
                    self.assertEqual(client.get(BASE+"/"+str(uuid4()),headers=headers).status_code,401)
                self.assertEqual(client.get("/api/v1/events/"+str(uuid4())).status_code,404)
                self.assertEqual(client.post("/api/v1/events",json={}).status_code,404)
                repo.assert_not_called()

    def test_valid_token_resolves_owner_not_request_header(self):
        from app.models.workspace import Workspace
        with patch.object(PostgresRepository,"check"), patch("app.core.access.PostgresRepository") as repo:
            repo.return_value.create.return_value=Workspace(workspace_id=uuid4())
            with TestClient(create_app(access=self.config, intelligence_path=Path("operator/catalog.sqlite3"))) as client:
                response=client.post(BASE,headers={"Authorization":"Bearer "+self.token,"X-Owner-ID":str(uuid4())})
                self.assertEqual(response.status_code,201,response.text)
                self.assertEqual(response.headers["cache-control"],"no-store")
                repo.assert_called_once_with("test-dsn",self.owner,Path("operator/catalog.sqlite3"))

    def test_local_mode_does_not_accept_a_fake_authentication_signal(self):
        with tempfile.TemporaryDirectory() as tmp, TestClient(create_app(Path(tmp)/"db.sqlite",access=AccessConfig())) as client:
            self.assertFalse(client.get("/api/v1/demo/config").json()["token_required"])
            self.assertEqual(client.post(BASE,headers={"Authorization":"Bearer "+self.token}).status_code,400)
            self.assertEqual(client.post(BASE).status_code,201)

    def test_failed_postgres_startup_does_not_fallback_to_sqlite(self):
        with patch.object(PostgresRepository,"check",side_effect=RuntimeError("private details")):
            with self.assertRaisesRegex(RuntimeError,"Protected database startup check failed"):
                with TestClient(create_app(access=self.config)):
                    pass
