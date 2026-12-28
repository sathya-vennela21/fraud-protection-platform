"""Operator-provisioned opaque demo tokens; no client-supplied owner identifier."""
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated
from uuid import UUID

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.demo_repository import DemoRepository
from app.core.postgres_repository import PostgresRepository

TOKEN = re.compile(r"[A-Za-z0-9_-]{43,128}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
bearer = HTTPBearer(auto_error=False, scheme_name="DemoAccessToken")


@dataclass(frozen=True, repr=False)
class AccessConfig:
    mode: str = "local"
    dsn: str | None = None
    credentials: tuple[tuple[str, UUID], ...] = ()

    @classmethod
    def from_env(cls):
        mode = os.getenv("FRAUD_MODE", "local")
        dsn = os.getenv("FRAUD_DATABASE_URL")
        token_file = os.getenv("FRAUD_TOKEN_FILE")
        if mode == "local" and not dsn and not token_file:
            return cls()
        if mode != "protected" or not dsn or not token_file:
            raise RuntimeError("Set FRAUD_MODE=protected, FRAUD_DATABASE_URL and FRAUD_TOKEN_FILE together")
        try:
            # File contains only SHA-256 digests of randomly generated tokens.
            def unique_pairs(pairs):
                data = {}
                for key, value in pairs:
                    if key in data:
                        raise ValueError("duplicate")
                    data[key] = value
                return data
            raw = json.loads(Path(token_file).read_text(), object_pairs_hook=unique_pairs)
            if not isinstance(raw, dict) or not 1 <= len(raw) <= 100:
                raise ValueError("invalid credential count")
            credentials = tuple((digest, UUID(owner)) for digest,owner in raw.items()
                                if isinstance(digest,str) and DIGEST.fullmatch(digest) and isinstance(owner,str))
            if len(credentials) != len(raw) or any(owner.int == 0 for _,owner in credentials):
                raise ValueError("invalid entries")
        except (OSError, ValueError, TypeError) as exc:
            raise RuntimeError("Invalid token digest configuration") from None
        return cls(mode, dsn, credentials)

    def authenticate(self, token: str) -> UUID | None:
        if not TOKEN.fullmatch(token):
            return None
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        owner = None
        for expected, candidate in self.credentials:
            if hmac.compare_digest(digest, expected):
                owner = candidate
        return owner


def deny():
    return HTTPException(401, "Valid demo access token required", headers={"WWW-Authenticate":"Bearer"})


def repository(request: Request, credential: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]) -> DemoRepository:
    config = request.app.state.access
    if config.mode == "local":
        if request.headers.getlist("authorization"):
            raise HTTPException(400, "Access tokens are only accepted in protected mode")
        return request.app.state.demo_repository
    # Require exactly one bearer header; owner is obtained only from server configuration.
    if credential is None or len(request.headers.getlist("authorization")) != 1 or credential.scheme.lower() != "bearer":
        raise deny()
    owner = config.authenticate(credential.credentials)
    if owner is None:
        raise deny()
    return PostgresRepository(config.dsn, owner, request.app.state.intelligence_path)


ScopedRepository = Annotated[DemoRepository, Depends(repository)]
