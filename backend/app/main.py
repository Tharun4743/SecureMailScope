"""FastAPI application entrypoint for SecureMailScope."""

import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.ai.ollama_client import OllamaClient
from app.api import ai, auth, dashboard, history, reports, scanner
from app.config import get_settings
from app.database.connection import SessionLocal, check_db_health, init_db
from app.database.models import ScanRecord
from app.schemas.common import ScanStatus
from app.services.brevo_service import BrevoService

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("securemailscope")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    # Recover any scans left in PENDING/RUNNING if the prior process restarted unexpectedly
    db = SessionLocal()
    try:
        stale = (
            db.query(ScanRecord)
            .filter(ScanRecord.status.in_([ScanStatus.PENDING.value, ScanStatus.RUNNING.value]))
            .all()
        )
        if stale:
            now = datetime.now(timezone.utc)
            for s in stale:
                s.status = ScanStatus.FAILED.value
                s.error_message = "Assessment interrupted by server restart before completion."
                s.completed_at = now
            db.commit()
            logger.warning("Marked %d stale in-progress scan(s) as FAILED on startup.", len(stale))
    finally:
        db.close()
    logger.info("SecureMailScope backend initialized.")
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="SecureMailScope API",
        version="1.0.0",
        description="AI-Assisted Cryptographic Security Posture Assessment for Secure Email Communications",
        lifespan=lifespan,
    )

    cors_origins = list(
        dict.fromkeys([*settings.allowed_origins, *settings.extension_origins, settings.frontend_origin.rstrip("/")])
    )
    origin_regex = (
        r"^(chrome-extension://[a-z]{32}|moz-extension://[0-9a-f-]+)$"
        if settings.app_env.strip().lower() != "production"
        else None
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_origin_regex=origin_regex,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["Content-Disposition"],
    )

    app.include_router(scanner.router)
    app.include_router(dashboard.router)
    app.include_router(history.router)
    app.include_router(ai.router)
    app.include_router(reports.router)
    app.include_router(auth.router)

    @app.get("/", tags=["system"])
    def root():
        return {
            "status": "ok",
            "service": settings.app_name,
            "docs": "/docs",
            "health": "/api/health",
        }

    @app.get("/api/health", tags=["system"])
    def health_check():
        ollama_ok = OllamaClient().is_available()
        db_ok = check_db_health()
        return {
            "status": "ok" if db_ok else "degraded",
            "app_name": settings.app_name,
            "database_backend": settings.database_backend,
            "database_connected": db_ok,
            "ollama_available": ollama_ok,
            "ollama_model": settings.ollama_model,
            "auth_required": settings.require_auth,
            "brevo_configured": BrevoService().is_configured(),
        }

    return app


app = create_app()
