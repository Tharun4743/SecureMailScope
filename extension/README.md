# SecureMailScope Mail Guard (Chrome & Edge Extension)

Automatically audits incoming emails inside **Gmail** and **Outlook Web** using a clean light-mode interface backed by the SecureMailScope FastAPI cryptographic engine.

## Features
- Automatically extracts the sender domain when you open any email thread in `mail.google.com` or `outlook.live.com` / `outlook.office.com`.
- Queries your **SecureMailScope** FastAPI backend (`http://127.0.0.1:8000`) to retrieve cached scores (<24h) or trigger a live assessment (`SPF`, `DKIM`, `DMARC`, `TLS/STARTTLS`, `MTA-STS`, `Cryptographic`).
- Displays an unobtrusive light-mode trust card in the bottom-right corner with inline expandable findings and one-click PDF export, plus updates the toolbar badge with the `0–100` posture score.
- Full tabbed popup UI (`Overview`, `Findings`, `AI Advisor`, `History`) with custom DKIM selector input, Ollama/deterministic fallback triage, and direct PDF/JSON report downloads.

## Load Unpacked in Chrome or Edge
1. Start the SecureMailScope FastAPI backend (`http://127.0.0.1:8000`).
2. Open `chrome://extensions` (or `edge://extensions`) and toggle **Developer mode** ON.
3. Click **Load unpacked** and select this `extension/` folder.
