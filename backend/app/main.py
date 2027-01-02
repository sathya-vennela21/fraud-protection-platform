"""Synthetic prototype: local SQLite or protected PostgreSQL; never public-facing."""
import os
import asyncio
import secrets
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.api.events import router
from app.api.investigations import router as investigations_router
from app.core.repository import EventRepository
from app.core.demo_repository import DemoRepository
from app.api.demo import router as demo_router, config_router
from app.core.access import AccessConfig
from app.core.postgres_repository import PostgresRepository
from app.core.privacy import ExpiredWorkspace, IntakeWithdrawn
from app.core.retention import retention_loop
from app.intelligence.catalog import DEFAULT_DB


def create_app(db_path: Path | None = None, access: AccessConfig | None = None,
               intelligence_path: Path | None = None) -> FastAPI:
    configuration = access if access is not None else AccessConfig.from_env()
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.access = configuration
        app.state.intake_secret = secrets.token_bytes(32)
        app.state.intelligence_path = (intelligence_path if intelligence_path is not None
                                       else Path(os.getenv("FRAUD_INTELLIGENCE_DB", str(DEFAULT_DB))))
        if configuration.mode == "protected":
            if not configuration.dsn or not configuration.credentials:
                raise RuntimeError("Protected mode requires a database and configured credentials")
            try:
                PostgresRepository.check(configuration.dsn)
            except Exception:
                raise RuntimeError("Protected database startup check failed; verify migrations, restricted role and connectivity") from None
        elif configuration.mode == "local":
            app.state.repository = EventRepository(db_path or Path(os.getenv("EVENT_DB", "data/events.sqlite3")))
            app.state.repository.initialise()
            app.state.demo_repository = DemoRepository(app.state.repository.path, app.state.intelligence_path)
            app.state.demo_repository.initialise()
        else:
            raise RuntimeError("Unsupported access mode")
        task=asyncio.create_task(retention_loop(app))
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="Fraud Protection Platform", version="0.7.0", lifespan=lifespan)
    if configuration.mode == "local":
        app.include_router(router)
        app.include_router(investigations_router)
    app.include_router(config_router)
    app.include_router(demo_router)

    @app.middleware("http")
    async def prevent_cache(request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health", tags=["system"])
    def health():
        return {"status": "ok", "schema_version": "1.0"}

    @app.exception_handler(ExpiredWorkspace)
    async def expired(request: Request, exc: ExpiredWorkspace):
        return JSONResponse(status_code=410,content={"detail":"Workspace retention expired"})

    @app.exception_handler(IntakeWithdrawn)
    async def withdrawn(request: Request, exc: IntakeWithdrawn):
        return JSONResponse(status_code=409,content={"detail":"Workspace intake consent was withdrawn"})

    @app.exception_handler(RequestValidationError)
    async def safe_validation_error(request: Request, exc: RequestValidationError):
        # Pydantic error bodies can otherwise echo sensitive submitted values.
        return JSONResponse(status_code=422, content={
            "detail": "Invalid event submission. Check the API schema and never submit secrets."
        })
    return app


app = create_app()
