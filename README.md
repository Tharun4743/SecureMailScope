<div align="center">

# 🛡️ SecureMailScope

### *AI-Assisted Cryptographic Security Posture Assessment for Email Communications (FastAPI + Chrome/Edge MV3 Extension)*

[![Live Demo](https://img.shields.io/badge/Live_Demo-tkmail.vercel.app-10B981?style=for-the-badge&logo=vercel&logoColor=white)](https://tkmail.vercel.app)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-059669?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Chrome & Edge MV3](https://img.shields.io/badge/Extension-Chrome_%26_Edge_MV3-18181B?style=for-the-badge&logo=googlechrome&logoColor=white)](extension/manifest.json)
[![PostgreSQL / SQLite](https://img.shields.io/badge/Database-PostgreSQL_%7C_SQLite-336791?style=for-the-badge&logo=postgresql&logoColor=white)](db/schema.sql)
[![License](https://img.shields.io/badge/License-All_Rights_Reserved-52525B?style=for-the-badge)](#license)

[Live Web Scanner & API](https://tkmail.vercel.app) · [Extension Manifest](extension/manifest.json) · [Database Schema](db/schema.sql) · [Privacy Policy](PRIVACY_POLICY.md)

</div>

---

## Visual Preview

<table>
  <tr>
    <td width="50%" align="center">
      <img src="store_assets/screenshot_1_overview_1280x800.png" alt="SecureMailScope Mail Guard Overview Popup" width="100%" />
      <br/><sub><b>Mail Guard Popup — Posture Overview &amp; Pillar Breakdown</b></sub>
    </td>
    <td width="50%" align="center">
      <img src="store_assets/screenshot_2_findings_advisor_1280x800.png" alt="SecureMailScope Findings & AI Advisor View" width="100%" />
      <br/><sub><b>Findings &amp; Evidence-Grounded AI Remediation Advisor</b></sub>
    </td>
  </tr>
</table>

---

## Existing Solutions & Critical Gaps

- **Fragmented Point-In-Time Checkers**: Traditional email security tools test SPF, DKIM, or DMARC in isolation without correlating transport-layer `SMTP STARTTLS`, `MTA-STS`, `DANE/TLSA`, `X.509` certificates, or cipher suites into a unified cryptographic posture score.
- **False Passes on Blocked Telemetry**: Many scanners silently mark transport checks as passing or omit them when outbound port 25 is blocked or unreachable, masking real-world downgrade exposure.
- **Ungrounded AI Remediation**: Generic LLM wrappers often hallucinate DNS records or remediation steps without tying recommendations to deterministic finding IDs and observed evidence.
- **Lack of In-Inbox & Forensic Context**: Webmail users in Gmail and Outlook Web lack real-time, non-intrusive sender posture visibility, while security analysts lack bounded, header-only `.eml` and `.pcap`/`.pcapng` handshake forensics.

---

## Proposed Solution

**SecureMailScope** unifies deterministic cryptographic auditing, passive network/header forensics, and evidence-grounded AI remediation into a single **FastAPI + Chrome/Edge MV3** platform:

- **9-Module Deterministic Audit Engine**: Evaluates `DNS/MX`, `SPF`, `DKIM`, `DMARC`, `SMTP STARTTLS`, `MTA-STS` & `TLS-RPT`, `X.509`, `OpenPGP`/ciphers, and `DANE/TLSA` using strict `PASS`, `FAIL`, `WARNING`, `UNKNOWN`, and `NOT TESTED` states.
- **5-Pillar Weighted Scoring & NIST Mapping**: Aggregates findings across `SPF` (15%), `DKIM` (20%), `DMARC` (20%), `TLS` (20%), and `Crypto/Certificates` (25%) alongside 6 NIST SP 800-52 Rev. 2 / IETF RFC compliance controls.
- **Evidence-Grounded AI Advisor**: Queries local **Ollama** (`llama3.1:8b`) strictly over deterministic finding IDs and observed evidence, filtering ungrounded claims and falling back to rule-based remediation when offline.
- **In-Inbox Mail Guard & Forensics**: Surfaces an isolated Shadow-DOM trust card (`#sms-mail-guard-root`) inside Gmail and Outlook Web while supporting passive `.pcap`/`.pcapng` handshake reconstruction and header-only `.eml` inspection.

---

## Technical Approach & System Architecture

The architecture separates the **Chrome/Edge MV3 Extension** (`extension/`), the **FastAPI Cryptographic Engine** (`backend/app/main.py`), and **Persistence & Transactional Email** (`db/schema.sql` + Brevo API v3), enforcing SSRF guardrails (`network_guard.py`), sliding-window rate limiting, and PyJWT + `bcrypt` RBAC (`Admin`, `Analyst`, `Viewer`).

```mermaid
flowchart TD
    subgraph Extension ["Chrome and Edge MV3 Extension (extension/)"]
        Webmail["Gmail and Outlook Shadow-DOM Card (#sms-mail-guard-root)"]
        BG["Service Worker (background.js: 24h Cache, Toolbar Badge)"]
        Popup["4-Tab Popup (Overview, Findings, AI Advisor, History)"]
    end

    subgraph FastAPI ["FastAPI 0.115+ Cryptographic Engine (backend/app/main.py)"]
        Guards["SSRF Network Guard + Sliding-Window Rate Limiter + RBAC JWT"]
        Analyzers["9 Deterministic Analyzers (DNS, SPF, DKIM, DMARC, TLS, MTA-STS, Cert, Crypto, PCAP)"]
        Engines["5 Engines (Scoring, Risk, Evidence, NIST 800-52 Compliance, Explainable ML)"]
        AIReports["Ollama Advisor (llama3.1:8b or Deterministic Fallback) + ReportLab PDF/JSON/CSV"]
    end

    subgraph Storage ["Persistence and Transactional Email"]
        DB[("SQLAlchemy 2.0: SQLite Default or PostgreSQL RLS (db/schema.sql)")]
        Brevo["Brevo REST API v3 (6-Digit OTP and Password Reset)"]
    end

    Webmail --> BG --> Guards
    Popup --> Guards
    Guards --> Analyzers --> Engines --> AIReports
    Analyzers --> DB
    AIReports --> DB
    Guards --> Brevo
```

---

## Impact

- **Zero Fabricated Telemetry**: Explicit `UNKNOWN` and `NOT TESTED` states prevent false-positive security assurances when SMTP port 25 or DNSSEC/TLSA records are unreachable.
- **Actionable, Auditable Compliance**: Maps technical email infrastructure findings directly to **NIST SP 800-52 Rev. 2** controls with exportable **ReportLab PDF**, **JSON**, and **CSV** compliance artifacts.
- **Privacy-Preserving Forensics**: Discards `.eml` message bodies, rejects private key uploads, and bounds `.pcap`/`.pcapng` parsing at 250 flows / 10 MiB.
- **Verified Reliability**: Backed by **44 automated `pytest` cases** covering analyzers, scoring, SSRF protection, and RBAC workflows.

---

## Key Features

- **Deterministic 9-Module Cryptographic Audits**: Evaluates `DNS/MX`, `SPF`, `DKIM`, `DMARC`, `SMTP STARTTLS`, `MTA-STS` & `TLS-RPT`, `X.509` certificates, `OpenPGP`/cipher suites, and `DANE/TLSA` using strict `PASS`, `FAIL`, `WARNING`, `UNKNOWN`, and `NOT TESTED` telemetry states (never fabricating passes when port 25 is blocked).
- **Weighted 5-Pillar Scoring & NIST SP 800-52 Rev. 2 Mapping**: Computes transparent scores across `SPF` (15%), `DKIM` (20%), `DMARC` (20%), `TLS` (20%), and `Crypto/Certificates` (25% combined) alongside 6 formal NIST SP 800-52 Rev. 2 / IETF RFC compliance controls and `ExplainableRiskEngine`.
- **Evidence-Grounded AI Advisor with Offline Fallback**: Integrates local **Ollama** (`llama3.1:8b` default) over deterministic finding IDs and observed evidence only—filtering ungrounded claim IDs and failing over seamlessly to rule-based remediation snippets.
- **Passive `.pcap`/`.pcapng` & Header-Only `.eml` Forensics**: Reconstructs SMTP (`25/465/587`), IMAP (`143/993`), and POP3 (`110/995`) handshakes (bounded at 250 flows / 10 MiB) to detect `STARTTLS` downgrades, cleartext `AUTH`, and weak ciphers while discarding `.eml` message bodies and rejecting private key uploads.
- **Chrome & Edge MV3 Mail Guard Extension**: Injects an isolated Shadow-DOM trust card (`#sms-mail-guard-root`) in Gmail and Outlook Web (`mail.google.com`, `outlook.live.com`, `outlook.office.com`, `outlook.office365.com`) paired with a 4-tab popup (`Overview`, `Findings`, `AI Advisor`, `History`) and `<24h` background worker cache.
- **SSRF Guardrails, RBAC & Exportable Compliance Reports**: Blocks loopback, RFC 1918, link-local, CGNAT, and NAT64 targets via `network_guard.py`, enforces sliding-window rate limits, supports PyJWT + `bcrypt` RBAC (`Admin`, `Analyst`, `Viewer`) with Brevo 6-digit OTP, exports ReportLab PDF/JSON/CSV artifacts, and is verified by 44 automated `pytest` cases.

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend API** | Python 3.11+, FastAPI (`>=0.115.0`), Uvicorn, Pydantic v2, `pydantic-settings` |
| **Browser Extension** | Chrome & Edge Manifest V3, Shadow DOM (`content.js`), Service Worker (`background.js`), Vanilla JS/CSS |
| **Crypto & Forensics** | `dnspython`, `cryptography`, `pyOpenSSL`, `certifi`, custom `.pcap`/`.pcapng` & header-only `.eml` parsers |
| **AI & Scoring Engines** | Ollama (`llama3.1:8b` + deterministic fallback), Weighted 5-Pillar Scoring, NIST SP 800-52 Rev. 2 Compliance Engine |
| **Database & Auth** | SQLAlchemy 2.0, SQLite (default) / PostgreSQL + `psycopg` (`db/schema.sql` 9 RLS tables), PyJWT, `bcrypt`, Brevo API v3 |
| **Reporting & Testing** | ReportLab PDF, JSON/CSV exporters, `pytest` (44 test cases), `pytest-asyncio`, `ruff`, Vercel & Docker |

---

## Author & Links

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

**All Rights Reserved** *(No standalone open-source license file is included in this repository)*. Built by **Tharunkumar K** ([@Tharun4743](https://github.com/Tharun4743)) for authorized cryptographic security posture assessments of email infrastructure.

<!-- =========================================================================
   SEO & RECRUITER METADATA
   Project: SecureMailScope — AI-Assisted Cryptographic Email Security Posture Engine & Chrome/Edge MV3 Extension
   Canonical URL: https://github.com/Tharun4743/SecureMailScope
   Live Demo: https://tkmail.vercel.app
   Author: Tharunkumar K (Tharun4743)
   Core Stack: Python 3.11, FastAPI, SQLAlchemy, PostgreSQL, SQLite, Chrome MV3, Edge MV3, dnspython, cryptography, pyOpenSSL, Ollama, ReportLab, PyJWT, Brevo API
   Domain: Cybersecurity, Email Security, SPF, DKIM, DMARC, STARTTLS, MTA-STS, DANE, X.509, PCAP Forensics, NIST SP 800-52 Rev. 2, AI Security Advisor
========================================================================= -->