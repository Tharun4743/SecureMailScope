<div align="center">

# 🛡️ SecureMailScope — AI-Assisted Email Cryptographic Posture Engine & Extension

### *Deterministic DNS/SPF/DKIM/DMARC/STARTTLS/MTA-STS/DANE/X.509/PCAP Verification with Evidence-Grounded Ollama Advisor & Chrome/Edge MV3 Mail Guard*

[![GitHub](https://img.shields.io/badge/GitHub-Tharun4743%2FSecureMailScope-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Tharun4743/SecureMailScope)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI_0.115%2B-059669?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Extension](https://img.shields.io/badge/Extension-Chrome_%26_Edge_MV3-18181B?style=for-the-badge&logo=googlechrome&logoColor=white)](extension/manifest.json)
[![Database](https://img.shields.io/badge/Database-PostgreSQL_%7C_SQLite-336791?style=for-the-badge&logo=postgresql&logoColor=white)](db/schema.sql)
[![AI](https://img.shields.io/badge/AI-Ollama_%2B_Grounded_Fallback-18181B?style=for-the-badge)](#)

[GitHub Repository](https://github.com/Tharun4743/SecureMailScope) • [Extension Releases](https://github.com/Tharun4743/SecureMailScope/releases) • [Privacy Policy](PRIVACY_POLICY.md) • [Edge Add-ons Guide](docs/EDGE_ADDONS_LISTING.md) • [Database Schema](db/schema.sql)

</div>

---

## 1. 📌 Problem Statement & Context

Security analysts and everyday webmail users lack transparent, cryptographically verifiable feedback on whether sender domains enforce genuine transport and identity defenses:

1. **Fragmented Manual Lookups Across Mail Standards**: Checking SPF recursion limits, DKIM RSA key bit-lengths, DMARC alignment policies, MX `STARTTLS` ciphers, `MTA-STS`, `TLS-RPT`, and `DANE/TLSA` requires chaining half a dozen brittle CLI utilities.
2. **Opaque & Unhonest Risk Scores**: Many external graders hide unreachable port-25 timeouts or generate synthetic generic passes instead of surfacing `NOT TESTED` or `UNKNOWN` gaps honestly.
3. **LLM Hallucination Risk in Security Audits**: Sending raw mail bodies or ungrounded prompts to cloud LLMs exposes private communications and risks fabricated CVE/configuration claims.

---

## 2. 🔍 Existing Solutions & Critical Gaps

| Evaluation Dimension | Online DNS Header Checkers | Cloud AI Security Wrappers | **SecureMailScope (`v1.0.0`)** |
| :--- | :--- | :--- | :--- |
| **Honest Incomplete Telemetry** | ⚠️ Silently skips blocked ports | ❌ Guesses missing states | ✅ **Strict `PASS` / `FAIL` / `WARNING` / `UNKNOWN` / `NOT TESTED` telemetry truth guarantee** |
| **AI Hallucination Control** | ❌ No AI advisor | ❌ Free-form LLM speculation | ✅ **Ollama (`llama3.1:8b`) receives deterministic Finding IDs only + ungrounded claim filtering + offline rule fallback** |
| **Passive & Deep Forensics** | ⚠️ DNS TXT lookups only | ❌ No PCAP or certificate parsing | ✅ **9 analyzers: DNS, SPF, DKIM, DMARC, TLS/MTA-STS/DANE, X.509/S/MIME/OpenPGP, header-only `.eml`, `.pcap`/`.pcapng`** |
| **Webmail & Privacy Guardrails** | ❌ Separate web lookup pages | ❌ Uploads full emails externally | ✅ **In-page MV3 Shadow-DOM Gmail/Outlook card (`#sms-mail-guard-root`) + SSRF IP block + zero `.eml` body retention** |

### ⚠️ Critical Limitations of Existing Alternatives:

- **Zero SSRF or Private Key Protection**: Unfiltered scanners allow DNS rebinding probes into internal loopback/private networks or inadvertently log PEM private keys.
- **No Machine-Readable Compliance Exports**: Command-line checks lack unified NIST SP 800-52 Rev. 2 control mapping and PDF/JSON/CSV artifact generation.

---

## 3. 💡 Proposed Solution & Architectural Innovation

**SecureMailScope** combines a **FastAPI (`>=0.115.0`) cryptographic audit backend (25 endpoints)** with a **Chrome/Edge Manifest V3 Browser Extension (`extension/`)**, **local Ollama integration**, **Brevo REST API v3 email OTP**, and a **9-table SQLAlchemy / PostgreSQL RLS schema (`db/schema.sql`)**:

- **Weighted 5-Pillar Scoring & NIST Compliance (`engines/`)**: Grades posture across `SPF` (`15%`), `DKIM` (`20%`), `DMARC` (`20%`), `TLS/MTA-STS/TLS-RPT/DANE` (`20%`), and `Crypto/Certificates` (`25%` combined: 60% Crypto + 40% Certificates; standalone Certificates `0%`), evaluating 6 NIST SP 800-52 Rev. 2 & RFC controls alongside `ExplainableRiskEngine` v1.0.
- **Passive `.pcap`/`.pcapng` & `.eml` Forensics**: Reconstructs SMTP (`25/465/587`), IMAP (`143/993`), and POP3 (`110/995`) handshakes (bounded at 250 flows / 10 MiB max) to uncover `STARTTLS` stripping, plaintext AUTH, deprecated TLS, weak ciphers, and peer certificates while discarding `.eml` bodies and rejecting uploaded private keys.
- **Strict Network & Rate-Limit Security (`network_guard.py`)**: Blocks SSRF attacks to loopback, link-local, CGNAT, and private RFC1918 subnets, enforces RFC 8461 §3.3 redirect restrictions on `MTA-STS` fetches, and applies `SlidingWindowRateLimiter`.
- **Browser MV3 Extension UI (`extension/`)**: Injects an isolated light-mode Shadow-DOM floating trust card (`content.js`, `#sms-mail-guard-root`) into Gmail (`mail.google.com`) and Outlook (`outlook.live.com`, `outlook.office.com`, `outlook.office365.com`), paired with a **4-tab popup (`Overview`, `Findings`, `AI Advisor`, `History`)**, `<24h` background worker cache, settings drawer, and one-click PDF/JSON export.

---

## 4. ⚙️ Technical Approach & System Architecture

### 📐 High-Level Architectural Flowchart:

```mermaid
graph TD
    subgraph Extension ["Chrome / Edge MV3 Extension (`extension/`)"]
        Webmail["Gmail & Outlook Content Card (`content.js`: `#sms-mail-guard-root`)"]
        BG["Service Worker (`background.js`: `<24h` Cache, Async Poll, Toolbar Badge)"]
        Popup["4-Tab Popup (`Overview`, `Findings`, `AI Advisor`, `History` + Settings)"]
    end

    subgraph FastAPI ["FastAPI 0.115+ Cryptographic Engine (`backend/app/main.py` · 25 Routes)"]
        Guards["`network_guard.py` (SSRF Block + SlidingWindowRateLimiter) & RBAC JWT (`Admin`/`Analyst`/`Viewer`)"]
        Analyzers["9 Analyzers (DNS, SPF, DKIM, DMARC, TLS/MTA-STS, Cert/Crypto, PCAP)"]
        Engines["5 Engines (`scoring`, `risk`, `evidence`, `compliance` NIST 800-52, `explainable_ml`)"]
        AIReports["Ollama Advisor (`llama3.1:8b` / Deterministic Fallback) + ReportLab PDF/JSON/CSV"]
    end

    subgraph Storage ["Persistence & Transactional Email"]
        DB[("SQLAlchemy 2.0: SQLite Default / PostgreSQL (`db/schema.sql` — 9 RLS Tables)")]
        Brevo["Brevo REST API v3 (`brevo_service.py`: OTP & Password Reset)"]
    end

    Webmail --> BG --> Guards
    Popup --> Guards
    Guards --> Analyzers --> Engines --> AIReports
    Analyzers --> DB
    AIReports --> DB
    Guards --> Brevo
```

### 📡 Complete Backend API Surface (25 Endpoints):

| Group | Endpoints | Purpose |
| :--- | :--- | :--- |
| **Health & Telemetry** | `GET /api/health`, `GET /api/dashboard`, `GET /api/history` | API liveness, aggregate metrics & historical scan index |
| **Scanning & Forensics** | `POST /api/scans`, `GET /api/scans/{scan_id}`, `GET /api/scans/{scan_id}/findings`, `GET /api/domains/{domain}/results`, `POST /api/certificates/analyze`, `POST /api/pcap/analyze` | Domain live audits, finding lists, X.509 cert analysis & passive PCAP forensics |
| **Grounded AI Advisor** | `GET /api/ai/status`, `GET /api/ai/scans/{scan_id}`, `POST /api/ai/analyze` | Ollama connectivity check & finding-grounded remediation synthesis |
| **Compliance Reports** | `GET /api/reports`, `GET /api/reports/{scan_id}/pdf`, `GET /api/reports/{scan_id}/json`, `GET /api/reports/{scan_id}/csv` | ReportLab PDF, JSON, and CSV exports |
| **Auth & RBAC (9 routes)** | `POST /api/auth/{register,verify-otp,resend-otp,login,forgot-password,reset-password}`, `GET /api/auth/me`, `GET /api/auth/users`, `PATCH /api/auth/users/{user_id}/role` | Brevo 6-digit OTP enrollment, PyJWT + bcrypt sessions (`Admin`, `Analyst`, `Viewer`) |

### 🔄 End-to-End Operational Lifecycle Workflow:

```mermaid
flowchart LR
    Detect["1. Extension Detects Sender Domain in Gmail/Outlook"] --> Probe["2. Run 9 Deterministic Analyzers (DNS, STARTTLS, Keys, PCAP)"]
    Probe --> Score["3. Compute Weighted Score + NIST SP 800-52 Controls"]
    Score --> Output["4. Ground Ollama Advisor & Export ReportLab PDF/JSON/CSV"]
```

### ⚡ Quickstart & Extension Setup:

```bash
# 1. Configure Backend Dependencies (Python >=3.11)
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# 2. Configure .env from .env.example (DATABASE_URL optional — SQLite defaults locally)
# Launch FastAPI Backend
uvicorn app.main:app --reload --port 8000

# 3. Install Browser Extension (Chrome / Edge -> Developer Mode -> Load unpacked)
# Option A: Download `SecureMailScope-Mail-Guard-v1.0.0.zip` from GitHub Releases and unzip
# Option B: Select the repository's `extension/` folder (`extension/manifest.json`) directly

# 4. Run Automated Tests & Linter
pytest -q          # Collects 44 unit & integration tests across 6 files in backend/tests/
ruff check app tests
```

---

## 5. 📈 Quantifiable Impact & Measurable Benefits

- **44 Automated Verification Cases**: `backend/tests/` covers SPF/DKIM/DMARC/TLS/Cert/Crypto analyzers, SSRF guards, validators, compliance controls, scoring, PCAP parsing, and FastAPI integration paths.
- **Strict Grounding Against AI Fabrication**: Ollama prompts include only deterministic scan finding IDs/summaries, preventing invented vulnerabilities while failing over cleanly offline.
- **Zero Plaintext Secret Leakage**: `network_guard.py`, `eml_parser.py`, and `openpgp_parser.py` discard message bodies and block private cryptographic key uploads.
- **Exportable Audit Trail**: Persists scans, evidence, findings, certificates, AI recommendations, and reports across 9 normalized relational tables ([`db/schema.sql`](db/schema.sql)) with instant PDF/JSON/CSV export.

---

## 6. 🚀 Feasibility, Operational Viability & Scalability

- **Environmental Honesty on Port 25**: Because consumer ISPs and cloud containers routinely throttle outbound TCP port `25`, blocked MX hosts report `NOT TESTED` transparently rather than misclassifying security posture, while `STARTTLS` explicitly measures transport encryption distinct from end-to-end S/MIME/OpenPGP confidentiality.
- **Flexible Persistence**: Runs locally zero-config with SQLite and promotes seamlessly to PostgreSQL (`db/schema.sql` with RLS policies) via `DATABASE_URL`.
- **Clean MV3 Browser Integration**: Requires no dedicated frontend web server build, executing inside lightweight Chrome/Edge extension scripts backed by FastAPI.

---

## 7. 👨‍💻 Engineering Author

<table border="0" itemscope itemtype="https://schema.org/Person">
  <tr>
    <td width="130" align="center" valign="middle">
      <img src="https://github.com/Tharun4743.png" width="105" style="border-radius: 6px;" alt="Tharunkumar K — Full Stack Developer & AI Systems Engineer at V.S.B. Engineering College" title="Tharunkumar K — V.S.B. Engineering College (VSBEC)" itemprop="image" />
    </td>
    <td>
      <h3 itemprop="name">Tharunkumar K</h3>
      <p>
        <b itemprop="jobTitle">Full-Stack Systems Engineer &amp; AI/ML Developer</b> | <b>V.S.B. Engineering College (VSBEC)</b><br/>
        🎓 <b>B.Tech in Information Technology</b> — <b>V.S.B. Engineering College, Karur</b> (Batch 2024–2028)<br/>
        💼 <b>Full-Stack Engineering Intern</b> — <b>Neura Global</b> (Certificate ID: <code>NG/SIP/2026/015</code>) · <b>Software Intern</b> — <b>Infosys Springboard</b><br/>
        🏆 <b>1st Place Winner</b> — <b>Code Thugs 2K26</b> | 🥉 <b>3rd Prize</b> — <b>Neural Minds AI/ML Hackathon</b><br/>
        🇮🇳 <b>National Finalist</b> — <b>Odoo × NMIT 2026 &amp; India Innovates 2026</b> | 🚀 <b>SIH 2025 &amp; 2026 Top 50 Nominee</b>
      </p>
      <p>
        🚀 <b>Flagship Engineering Systems:</b><br/>
        • ⚡ <b>GOAT Code Editor (GOAT-CE)</b> — Real-Time Collaborative Web IDE, WebRTC Voice Mesh &amp; AI &nbsp;<a href="https://github.com/Tharun4743/GOAT-CE"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a>&nbsp;<a href="https://goatcode-editor.onrender.com"><img src="https://img.shields.io/badge/Live_Demo-10B981?style=flat-square&logo=vercel&logoColor=white" alt="Live Demo" /></a><br/>
        • 🏛️ <b>VSBEC IT Vault (TaskManager)</b> — Institutional Task Governance, Coding Sandbox &amp; LeetCode/GitHub Sync &nbsp;<a href="https://github.com/Tharun4743/taskmanager"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a>&nbsp;<a href="https://taskmanagervsbec.vercel.app/"><img src="https://img.shields.io/badge/Live_Demo-10B981?style=flat-square&logo=vercel&logoColor=white" alt="Live Demo" /></a><br/>
        • 🔍 <b>FINDORA AI</b> — 6-Signal Campus Lost &amp; Found Intelligence Network &amp; Telegram Bot &nbsp;<a href="https://github.com/Tharun4743/findora-ai"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a>&nbsp;<a href="https://findoravsbec.vercel.app"><img src="https://img.shields.io/badge/Live_Demo-10B981?style=flat-square&logo=vercel&logoColor=white" alt="Live Demo" /></a><br/>
        • 🧠 <b>TK-Vault (AURA)</b> — Sovereign Document Intelligence &amp; Air-Gapped Local RAG Engine &nbsp;<a href="https://github.com/Tharun4743/TK-Vault"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a><br/>
        • 🛡️ <b>SecureMailScope</b> — AI-Assisted Cryptographic Email Security Posture Engine &amp; MV3 Extension &nbsp;<a href="https://github.com/Tharun4743/SecureMailScope"><img src="https://img.shields.io/badge/Code-181717?style=flat-square&logo=github&logoColor=white" alt="Code" /></a>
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

## 8. 🔒 License

**All Rights Reserved** *(No standalone open-source license file is distributed at repository root)*. Engineered by **Tharunkumar K** ([@Tharun4743](https://github.com/Tharun4743)) strictly for authorized security posture assessments of mail infrastructure you own or have permission to evaluate.

<!-- =========================================================================
   SEO & RECRUITER METADATA
   Project: SecureMailScope — Cryptographic Email Posture Engine & MV3 Extension
   Canonical URL: https://github.com/Tharun4743/SecureMailScope
   Author: Tharunkumar K (Tharun4743)
========================================================================= -->
