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
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Inter', system-ui, -apple-system, sans-serif; }
    body { background: #fafafa; color: #18181b; min-height: 100vh; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 24px; }
    .wrap { max-width: 780px; width: 100%; }
    .card { background: #ffffff; border: 1px solid #e4e4e7; border-radius: 16px; padding: 32px; box-shadow: 0 4px 24px rgba(0,0,0,0.04); }
    .top { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 16px; }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 18px; color: #09090b; }
    .logo { width: 32px; height: 32px; border-radius: 8px; background: #18181b; color: #fff; display: grid; place-items: center; font-size: 15px; }
    .badge { background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
    h1 { font-size: 26px; font-weight: 700; color: #09090b; letter-spacing: -0.02em; margin-bottom: 6px; }
    p.sub { color: #52525b; font-size: 14px; margin-bottom: 20px; line-height: 1.55; }
    .row { display: flex; gap: 10px; margin-bottom: 12px; }
    input { flex: 1; background: #ffffff; border: 1px solid #d4d4d8; color: #09090b; padding: 12px 14px; border-radius: 10px; font-size: 14px; outline: none; transition: border-color .15s; }
    input:focus { border-color: #18181b; }
    button { background: #18181b; color: #ffffff; border: none; padding: 12px 20px; border-radius: 10px; font-weight: 600; font-size: 14px; cursor: pointer; transition: background .15s; }
    button:hover { background: #27272a; }
    button:disabled { opacity: .6; cursor: wait; }
    .chips { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 20px; font-size: 12px; color: #71717a; }
    .chip { background: #f4f4f5; color: #27272a; border: 1px solid #e4e4e7; padding: 4px 10px; border-radius: 999px; cursor: pointer; font-size: 12px; }
    .chip:hover { background: #e4e4e7; }
    #result { margin-top: 16px; background: #fafafa; border: 1px solid #e4e4e7; border-radius: 12px; padding: 18px; display: none; }
    .summary { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; padding-bottom: 14px; border-bottom: 1px solid #e4e4e7; margin-bottom: 14px; }
    .score-box { display: flex; align-items: baseline; gap: 8px; }
    .score { font-size: 28px; font-weight: 800; color: #09090b; }
    .grade { font-size: 13px; font-weight: 700; padding: 3px 10px; border-radius: 999px; background: #18181b; color: #fff; }
    .findings { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
    .finding { background: #ffffff; border: 1px solid #e4e4e7; border-radius: 10px; padding: 10px 12px; font-size: 12px; }
    .finding .title { font-weight: 600; color: #09090b; margin-bottom: 3px; }
    .finding .meta { color: #52525b; }
    .links { display: flex; gap: 18px; flex-wrap: wrap; margin-top: 22px; padding-top: 16px; border-top: 1px solid #f4f4f5; font-size: 13px; }
    .links a { color: #3f3f46; text-decoration: none; font-weight: 500; }
    .links a:hover { color: #09090b; text-decoration: underline; }
    .foot { text-align: center; margin-top: 14px; font-size: 12px; color: #71717a; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <div class="top">
        <div class="brand"><div class="logo">S</div> SecureMailScope</div>
        <span class="badge">API Online • Zero-Login Public Scanner</span>
      </div>
      <h1>Email Cryptographic Posture Audit</h1>
      <p class="sub">Inspect SPF, DKIM, DMARC, STARTTLS, MTA-STS, and DANE DNS/TLS posture for any mail domain in seconds.</p>
      <form class="row" id="scanForm" style="margin-bottom: 20px;">
        <input id="domainInput" type="text" placeholder="Enter domain (e.g. google.com, workday.kla.com)" required />
        <button id="scanBtn" type="submit">Audit Domain</button>
      </form>
      <div id="result"></div>
      <div class="links">
        <a href="/docs">Swagger API Docs</a>
        <a href="/api/health">Health Status</a>
        <a href="https://github.com/Tharun4743/SecureMailScope/releases/tag/v1.0.0" target="_blank">Download Chrome/Edge Extension</a>
        <a href="https://github.com/Tharun4743/SecureMailScope" target="_blank">GitHub Repository</a>
      </div>
    </div>
    <div class="foot">Built by <a href="https://tharunkumark4743.netlify.app/" target="_blank" rel="noopener noreferrer" style="color:#18181b;font-weight:600;text-decoration:none;">Tharunkumar K</a> • <a href="https://www.linkedin.com/in/tharunkumark4743" target="_blank" rel="noopener noreferrer" style="color:#52525b;text-decoration:none;">LinkedIn</a> • <a href="https://github.com/Tharun4743" target="_blank" rel="noopener noreferrer" style="color:#52525b;text-decoration:none;">GitHub</a> • FastAPI + OpenSSL + Chrome/Edge MV3</div>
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
      resBox.style.display = 'block'; resBox.innerHTML = '<div style="font-size:13px;color:#52525b;">Running DNS, TLS &amp; cryptographic posture audit...</div>';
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
          `<div class="finding"><div class="title">${f.title || f.protocol || f.category || 'Check'}</div><div class="meta">${f.severity || f.status || 'Info'}</div></div>`
        ).join('');
        resBox.innerHTML = `<div class="summary"><div><div style="font-size:12px;color:#71717a;">Domain</div><div style="font-size:16px;font-weight:700;">${data.domain || domain}</div></div><div class="score-box"><span class="score">${score}</span><span style="font-size:13px;color:#71717a;">/100</span><span class="grade">Grade ${grade}</span></div></div><div class="findings">${findings || '<div class="finding">No issues reported.</div>'}</div>`;
      } catch (err) {
        resBox.innerHTML = `<span style="color:#dc2626;font-size:13px;">Error: ${err.message}</span>`;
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
