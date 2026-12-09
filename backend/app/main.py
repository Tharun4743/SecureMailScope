"""FastAPI application entrypoint for SecureMailScope."""

import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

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

    @app.get("/", response_class=HTMLResponse, tags=["system"])
    def root():
        return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SecureMailScope — Email Cryptographic Posture Engine</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: system-ui, -apple-system, sans-serif; }
    body { background: #0b1120; color: #e2e8f0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 16px; max-width: 720px; width: 100%; padding: 32px; box-shadow: 0 20px 50px rgba(0,0,0,.45); }
    .badge { display: inline-block; background: rgba(16,185,129,.15); color: #34d399; border: 1px solid rgba(16,185,129,.35); padding: 4px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; margin-bottom: 12px; }
    h1 { font-size: 28px; color: #f8fafc; margin-bottom: 8px; }
    p.sub { color: #94a3b8; font-size: 14px; margin-bottom: 24px; line-height: 1.5; }
    .row { display: flex; gap: 10px; margin-bottom: 18px; }
    input { flex: 1; background: #0f172a; border: 1px solid #334155; color: #f8fafc; padding: 12px 14px; border-radius: 10px; font-size: 15px; outline: none; }
    input:focus { border-color: #10b981; }
    button { background: #10b981; color: #052e16; border: none; padding: 12px 20px; border-radius: 10px; font-weight: 700; font-size: 15px; cursor: pointer; }
    button:disabled { opacity: .6; cursor: wait; }
    .links { display: flex; gap: 16px; flex-wrap: wrap; margin-top: 20px; font-size: 13px; }
    .links a { color: #34d399; text-decoration: none; }
    .links a:hover { text-decoration: underline; }
    #result { margin-top: 16px; background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 16px; display: none; font-size: 13px; line-height: 1.6; }
    .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-top: 12px; }
    .pill { background: #1e293b; padding: 8px 10px; border-radius: 8px; font-size: 12px; }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">API Online • Zero-Login Public Scanner</span>
    <h1>SecureMailScope</h1>
    <p class="sub">AI-assisted email cryptographic posture engine. Audit SPF, DKIM, DMARC, STARTTLS, MTA-STS, and DANE for any domain.</p>
    <form class="row" id="scanForm">
      <input id="domainInput" type="text" placeholder="Enter domain (e.g. google.com, workday.kla.com)" required />
      <button id="scanBtn" type="submit">Audit Domain</button>
    </form>
    <div id="result"></div>
    <div class="links">
      <a href="/docs">Swagger API Docs</a>
      <a href="/api/health">Health Status</a>
      <a href="https://github.com/Tharun4743/SecureMailScope/releases/tag/v1.0.0" target="_blank">Download Chrome/Edge Extension</a>
      <a href="https://github.com/Tharun4743/SecureMailScope" target="_blank">GitHub</a>
    </div>
  </div>
  <script>
    const form = document.getElementById('scanForm');
    const input = document.getElementById('domainInput');
    const btn = document.getElementById('scanBtn');
    const resBox = document.getElementById('result');
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const domain = input.value.trim();
      if (!domain) return;
      btn.disabled = true; btn.textContent = 'Scanning...';
      resBox.style.display = 'block'; resBox.innerHTML = 'Running cryptographic & DNS posture audit...';
      try {
        const r = await fetch('/api/scans', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ domain })
        });
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || 'Scan failed');
        const score = data.overall_score ?? 'N/A';
        const grade = data.risk_grade ?? data.grade ?? '-';
        const findings = (data.findings || []).slice(0, 6).map(f =>
          `<div class="pill"><b>${f.protocol || f.category || 'Check'}</b>: ${f.status || f.severity || 'Info'}</div>`
        ).join('');
        resBox.innerHTML = `<div><b>Domain:</b> ${data.domain || domain} &nbsp;|&nbsp; <b>Score:</b> ${score}/100 &nbsp;|&nbsp; <b>Grade:</b> ${grade}</div><div class="grid">${findings}</div>`;
      } catch (err) {
        resBox.innerHTML = `<span style="color:#f87171;">Error: ${err.message}</span>`;
      } finally {
        btn.disabled = false; btn.textContent = 'Audit Domain';
      }
    });
  </script>
</body>
</html>"""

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
