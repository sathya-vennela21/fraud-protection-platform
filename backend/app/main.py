"""Day 1 local-only prototype. Do not expose to the internet without authentication."""
import os
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.api.events import router
from app.api.investigations import router as investigations_router
from app.core.repository import EventRepository
from app.core.demo_repository import DemoRepository
from app.api.demo import router as demo_router


def create_app(db_path: Path | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.repository = EventRepository(db_path or Path(os.getenv("EVENT_DB", "data/events.sqlite3")))
        app.state.repository.initialise()
        app.state.demo_repository = DemoRepository(app.state.repository.path)
        app.state.demo_repository.initialise()
        yield

    app = FastAPI(title="Fraud Protection Platform", version="0.5.0", lifespan=lifespan)
    app.include_router(router)
    app.include_router(investigations_router)
    app.include_router(demo_router)

    @app.get("/health", tags=["system"])
    def health():
        return {"status": "ok", "schema_version": "1.0"}

    @app.exception_handler(RequestValidationError)
    async def safe_validation_error(request: Request, exc: RequestValidationError):
        # Pydantic error bodies can otherwise echo sensitive submitted values.
        return JSONResponse(status_code=422, content={
            "detail": "Invalid event submission. Check the API schema and never submit secrets."
        })
    return app


app = create_app()
