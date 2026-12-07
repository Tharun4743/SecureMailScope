# SecureMailScope — AI-Assisted Cryptographic Security Posture Assessment for Email Communications

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-059669.svg?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Chrome Extension](https://img.shields.io/badge/Extension-Chrome_%26_Edge_MV3-18181B.svg?style=flat-square&logo=googlechrome&logoColor=white)](extension/)
[![Cryptography](https://img.shields.io/badge/Crypto-OpenSSL_3_%2B_PyCA-047857.svg?style=flat-square)](#)
[![Database](https://img.shields.io/badge/Database-PostgreSQL_%7C_SQLite-336791.svg?style=flat-square&logo=postgresql&logoColor=white)](db/schema.sql)
[![AI](https://img.shields.io/badge/AI-Ollama_%2B_Grounded_Fallback-18181B.svg?style=flat-square)](#)
[![Reporting](https://img.shields.io/badge/Reports-ReportLab_PDF_%7C_JSON_%7C_CSV-D97706.svg?style=flat-square)](#)

**SecureMailScope** is a real-time **AI-Assisted Cryptographic Security Posture Assessment** platform and **Chrome/Edge Manifest V3 Extension** for evaluating email communication infrastructure. It combines **deterministic protocol and cryptographic verification** (`DNS`, `SPF`, `DKIM`, `DMARC`, `SMTP STARTTLS`, `MTA-STS`, `TLS-RPT`, `DANE/TLSA`, `X.509`, `S/MIME`, `OpenPGP`, `.eml`, and passive `.pcap`/`.pcapng` inspection) with **evidence-grounded Ollama AI interpretation** (with automatic deterministic fallback when offline) and **ReportLab PDF/JSON/CSV compliance reporting**.

---

## Core Design Guarantees

- **Zero Fabricated Results**: Every vulnerability, status (`PASS`, `FAIL`, `WARNING`, `UNKNOWN`, `NOT TESTED`), and deduction originates strictly from live DNS/SMTP/cryptographic inspection. Unavailable telemetry (such as blocked TCP port 25 or unguessed DKIM selectors) is marked `NOT TESTED` or `UNKNOWN`—never credited as passing.
- **Evidence-Grounded AI Advisor**: Ollama receives structured deterministic finding IDs only and never invents scan findings, CVEs, or evidence; any ungrounded AI claim is filtered automatically, and offline execution switches cleanly to deterministic rule-based triage.
- **Strict Privacy & SSRF Guardrails**: Rejects private/loopback/link-local/CGNAT IPs (preventing DNS rebinding and internal-network scanning), rejects private key uploads (`BEGIN PRIVATE KEY`, `PGP PRIVATE KEY BLOCK`), discards `.eml` message bodies immediately, and enforces HTTP redirect blocking on `MTA-STS` fetches per RFC 8461 §3.3.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Ext ["Browser Extension (Chrome / Edge MV3 — Light UI)"]
        CS["content.js (Gmail & Outlook Web Floating Card)"]
        BG["background.js (Service Worker & Badge Telemetry)"]
        PU["popup.html / popup.js (Overview, Findings, AI Advisor, History)"]
        CS <--> BG <--> PU
    end

    subgraph API ["FastAPI Assessment Engine (:8000)"]
        Routers["/api/scans • /api/ai • /api/reports • /api/history • /api/certificates • /api/pcap"]
        Analyzers["DNS • SPF • DKIM • DMARC • SMTP STARTTLS • MTA-STS • X.509/OpenPGP • Crypto • PCAP"]
        Scoring["Scoring, Risk, Compliance & Evidence Engines"]
        AI["Ollama Client + Deterministic Grounded Fallback"]
        PDF["ReportLab PDF / JSON / CSV Exporter"]
        Routers --> Analyzers --> Scoring
        Scoring --> AI
        Scoring --> PDF
    end

    subgraph Store ["Persistence"]
        DB[("PostgreSQL (Supabase / Local) or SQLite")]
    end

    BG -->|"REST / JSON"| Routers
    PU -->|"PDF / JSON / AI"| Routers
    Scoring --> DB
```

---

## Repository Structure

```text
SecureMailScope/
├── extension/                    # Chrome & Edge MV3 Mail Guard (light-mode UI)
│   ├── manifest.json             # MV3 permissions & Gmail/Outlook host bindings
│   ├── background.js             # Service worker: caching (<24h), scan orchestration, badge state
│   ├── content.js                # Shadow-DOM trust card injected into Gmail & Outlook Web
│   ├── popup.html / .css / .js   # 4-tab popup (Overview, Findings, AI Advisor, History) + PDF/JSON export
│   └── icons/                    # Extension icons (16, 48, 128)
├── backend/                      # Python 3.11+ FastAPI Cryptographic Engine
│   ├── app/
│   │   ├── main.py               # FastAPI entrypoint, CORS for extensions, /api/health
│   │   ├── config.py             # Typed pydantic-settings environment config
│   │   ├── api/                  # scanner, ai, reports, history, dashboard, auth routers
│   │   ├── analyzers/            # dns, spf, dkim, dmarc, tls, mta_sts, certificate, crypto, pcap
│   │   ├── engines/              # scoring_engine, risk_engine, evidence_engine, compliance_engine, explainable_ml
│   │   ├── ai/                   # ollama_client, advisor, prompts
│   │   ├── database/             # SQLAlchemy 2.0 ORM models & session/health manager
│   │   ├── schemas/              # Pydantic v2 request & response contracts
│   │   ├── services/             # scan_service, report_service (ReportLab), auth_service, brevo_service
│   │   └── utils/                # domain/upload validators, SSRF/rate guards, OpenPGP, .eml & .pcap parsers
│   ├── tests/                    # Automated Pytest deterministic & API integration suite (44 tests)
│   ├── Dockerfile                # Production FastAPI container image
│   ├── pyproject.toml            # Pytest & Ruff configuration
│   └── requirements.txt          # Pinned runtime & test dependencies
├── db/
│   └── schema.sql                # Standalone idempotent PostgreSQL / Supabase DDL + RLS policies
├── tests/
│   └── api-tests.http            # REST Client verification collection (zero secrets)
├── .env.example                  # Root environment variable template
└── README.md
```

---

## Security Assessment Modules & Scoring Weights

| Module | Weight | Verified Checks & Standards |
| :--- | :---: | :--- |
| **SPF Analyzer** | `15%` | Existence, RFC 7208 syntax, duplicate `v=spf1` PermError, `+all` / `?all` / `~all` / `-all`, deprecated `ptr`, recursive 10-DNS-lookup limit & cycle detection |
| **DKIM Analyzer** | `20%` | Custom + common selector DNS probing, ASN.1 DER RSA key length (`<1024`, `1024`, `2048+` bits), RFC 8463 `Ed25519`, revoked `p=`, `h=sha1` deprecation, `t=y` flag |
| **DMARC Analyzer** | `20%` | `_dmarc` existence, duplicate record check, syntax validation, `p=none`/`quarantine`/`reject`, `sp=`, `pct=`, `adkim`/`aspf` alignment, `rua`/`ruf` URI validation |
| **TLS & MTA-STS** | `20%` | MX discovery, SSRF-guarded TCP/25 `EHLO` + `STARTTLS`, TLS 1.2/1.3 & legacy TLS 1.0/1.1 detection, AEAD/PFS cipher evaluation, DANE `TLSA`, `_mta-sts` + redirect-free HTTPS policy, `_smtp._tls` TLS-RPT |
| **Cryptographic & Certificates** | `25%` | X.509 expiry, self-signed, CA chain trust, SAN hostname matching, RSA/ECC key strength, signature hash checks, S/MIME & OpenPGP public-key inspection, safe `.eml` header analysis, passive `.pcap`/`.pcapng` TLS audit, PQC HNDL inventory |

> **Transport Scope Notice**: `STARTTLS` encrypts hop-by-hop SMTP transport between mail servers only and does not guarantee end-to-end email encryption (use S/MIME or OpenPGP for end-to-end confidentiality).

---

## Key Backend API Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Database, Ollama, auth, and Brevo readiness probe |
| `POST` | `/api/scans` | Trigger live domain assessment (`async_scan=true` supported) |
| `GET` | `/api/scans/{scan_id}` | Full scan details, module scores, findings, certs, and scoring methodology |
| `GET` | `/api/scans/{scan_id}/findings` | Filtered findings (`module`, `severity`, `status`) with observed evidence |
| `GET` | `/api/domains/{domain}/results` | Latest scan and historical timeline for a domain |
| `GET` | `/api/history` | Paginated historical scan ledger with score and vulnerability deltas |
| `POST` | `/api/ai/analyze` | Generate or refresh grounded AI triage (Ollama or deterministic fallback) |
| `POST` | `/api/certificates/analyze` | Inspect uploaded X.509, S/MIME, OpenPGP public key, or `.eml` headers |
| `POST` | `/api/pcap/analyze` | Reconstruct and audit SMTP/IMAP/POP3 TLS sessions from `.pcap` / `.pcapng` |
| `GET` | `/api/reports/{scan_id}/pdf` | Download ReportLab compliance PDF (`json` and `csv` also available) |

---

## Setup & Running Locally

### 1. Configure Environment
Copy `.env.example` to `.env` (never commit `.env` or private keys):
- **PostgreSQL / Supabase**: Execute [`db/schema.sql`](db/schema.sql) and set `DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST:5432/DBNAME`.
- **Local SQLite (Zero-Config)**: Leave `DATABASE_URL` at the default SQLite path to auto-initialize all 9 tables on startup.
- **Optional Ollama AI**: Run `ollama serve` and `ollama pull llama3.1:8b` (`http://127.0.0.1:11434`). When Ollama is unavailable, SecureMailScope switches automatically to its deterministic fallback advisor.

### 2. Start the FastAPI Backend
```powershell
cd backend
uv venv .venv
uv pip install --python .venv\Scripts\python.exe -r requirements.txt
.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 3. Load the Chrome / Edge Browser Extension
1. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
2. Click **Load unpacked** and select the [`extension/`](extension/) folder.
3. Open **Gmail** or **Outlook Web** to see real-time sender trust scores directly in the bottom-right card, or click the toolbar icon to inspect **Overview**, **Findings**, **AI Advisor**, **History**, and export **PDF / JSON** reports.

---

## Verification & Automated Tests

```powershell
# Backend unit & API integration suite (44 tests)
cd backend
.venv\Scripts\python.exe -m pytest -v

# Python linter
.venv\Scripts\ruff.exe check app tests

# Browser extension syntax check
cd ..\extension
node --check background.js
node --check content.js
node --check popup.js
```

---

## Known Environmental Limitations
- Outbound TCP port `25` is commonly blocked by residential ISPs, cloud sandboxes, or local firewalls. When all MX hosts time out on port `25`, live SMTP probing and peer certificate retrieval report `NOT TESTED` transparently instead of fabricating pass/fail results.
- `STARTTLS` validates hop-by-hop mail server transport encryption only and is distinct from end-to-end message encryption (S/MIME / OpenPGP).

---

## Author & Engineering Credentials
<table border="0" itemscope itemtype="https://schema.org/Person">
  <tr>
    <td width="130" align="center" valign="middle">
      <img src="https://github.com/Tharun4743.png" width="105" style="border-radius: 6px;" alt="Tharunkumar K — Full Stack Developer & AI Systems Engineer at V.S.B. Engineering College" title="Tharunkumar K — V.S.B. Engineering College (VSBEC)" itemprop="image" />
    </td>
    <td>
      <h3 itemprop="name">Tharunkumar K</h3>
      <p>
        <b itemprop="jobTitle">Full Stack Developer & AI Systems Engineer</b> | <b>V.S.B. Engineering College (VSBEC)</b><br/>
        🎓 <b>B.Tech in Information Technology</b> — <b>V.S.B. Engineering College, Karur</b> (Batch 2024–2028)<br/>
        💼 <b>Full Stack Development Intern</b> — <b>Neura Global</b> (Certificate ID: <code>NG/SIP/2026/015</code>)<br/>
        🏆 <b>2× Hackathon Winner</b> | 🥇 <b>CODE THUGS 2K26</b> | 🥉 <b>Neural Minds</b><br/>
        🇮🇳 <b>India Innovates 2026 & Odoo × NMIT 2026 Finalist</b> | 🚀 <b>SIH 2025 & 2026 Top 50</b><br/>
        🌟 Recognized for <b>Best GitHub Profile & Top Developer</b> @ <b>V.S.B. ENGINEERING COLLEGE</b>
      </p>
      <p>
        🚀 <b>Top Flagship Engineering Projects:</b><br/>
        • 🛡️ <b>SecureMailScope</b> — AI-Assisted Cryptographic Email Security Posture Engine & Browser Extension &nbsp;<a href="https://github.com/Tharun4743/SecureMailScope"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a><br/>
        • 🏛️ <b>TaskManager (VSBEC IT Vault)</b> — Institutional Task Governance & LeetCode/GitHub Sync &nbsp;<a href="https://github.com/Tharun4743/Taskmanager"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a>&nbsp;<a href="https://it-taskmanager.vercel.app/"><img src="https://img.shields.io/badge/Live_Demo-10B981?style=flat-square&logo=vercel&logoColor=white" alt="Live Demo" /></a><br/>
        • 🧠 <b>TK-Vault</b> — Sovereign Document Intelligence & Air-Gapped RAG Engine &nbsp;<a href="https://github.com/Tharun4743/TK-Vault"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a><br/>
        • 🪖 <b>Smart Helmet IoT</b> — SIH Top 50 Dual-Unit Motorcycle Accident Prevention System &nbsp;<a href="https://github.com/Tharun4743/AGILE-INNOVATORS-smart-helmet-"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a><br/>
        • ⚡ <b>GOAT-CE</b> — Isolated Distributed Multi-Language Code Execution Sandbox &nbsp;<a href="https://github.com/Tharun4743/GOAT-CE"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a>
      </p>
      <p>
        <a href="https://tharunkumark4743.netlify.app/"><img src="https://img.shields.io/badge/Portfolio-0284c7?style=flat-square&logo=googlechrome&logoColor=white" alt="Portfolio" /></a>&nbsp;
        <a href="https://github.com/Tharun4743"><img src="https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white" alt="GitHub" /></a>&nbsp;
        <a href="https://www.linkedin.com/in/tharunkumark4743"><img src="https://img.shields.io/badge/LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white" alt="LinkedIn" /></a>&nbsp;
        <a href="https://leetcode.com/u/Tharunkumar__K/"><img src="https://img.shields.io/badge/LeetCode-FFA116?style=flat-square&logo=leetcode&logoColor=white" alt="LeetCode" /></a>&nbsp;
        <a href="mailto:tharunkumark42007@gmail.com"><img src="https://img.shields.io/badge/Email-EA4335?style=flat-square&logo=gmail&logoColor=white" alt="Email" /></a>
      </p>
    </td>
  </tr>
</table>

---

## License
Engineered by **Tharunkumar K**. Intended for authorized security posture assessments of domains and mail infrastructure you own or have explicit permission to evaluate.
