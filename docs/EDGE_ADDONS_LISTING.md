# Microsoft Edge Add-ons Submission Guide — SecureMailScope Mail Guard

Complete copy-paste specification for submitting **`store_assets/SecureMailScope-Mail-Guard-v1.0.0.zip`** to the **Microsoft Edge Add-ons** store (`$0` USD registration — completely free via Microsoft Partner Center).

---

## 1. Account & Dashboard Link
1. Open the [Microsoft Partner Center — Edge Overview](https://partner.microsoft.com/dashboard/microsoftedge/overview).
2. Sign in with any **Microsoft Account (MSA)** and enroll in the **Microsoft Edge program** (**\$0 registration fee**).
3. Click **Create new extension**.

---

## 2. Packages Tab
- Upload [`store_assets/SecureMailScope-Mail-Guard-v1.0.0.zip`](../store_assets/SecureMailScope-Mail-Guard-v1.0.0.zip).
- Manifest `version`: `1.0.0`, `manifest_version`: `3`.

---

## 3. Properties Tab
- **Category**: `Developer Tools` *(or `Productivity` / `Privacy & Security`)*
- **Privacy Policy URL**: `https://github.com/Tharun4743/SecureMailScope/blob/main/PRIVACY_POLICY.md`
- **Website URL**: `https://github.com/Tharun4743/SecureMailScope`
- **Support Contact Details**: `tharunkumark42007@gmail.com`

---

## 4. Store Listings Tab (English)

- **Short Description** *(max 132 chars)*:
  `Audit email sender domains in Gmail & Outlook for SPF, DKIM, DMARC, STARTTLS, and MTA-STS security posture.`
- **Description**:
```text
SecureMailScope Mail Guard audits email sender domains directly inside Gmail and Outlook Web to verify transport and domain authentication posture without reading or uploading email message bodies.

Key Features:
- Automatic Sender Domain Detection in Gmail (mail.google.com) and Outlook Web (outlook.live.com, outlook.office.com, outlook.office365.com).
- 5-Pillar Assessment: Evaluates SPF, DKIM, DMARC, SMTP STARTTLS / MTA-STS / TLS-RPT / DANE, and cryptographic key strength (0-100 posture score).
- Honest Telemetry Reporting: Unreachable probes (such as blocked TCP port 25) appear transparently as NOT TESTED or UNKNOWN rather than fabricated passes.
- 4-Tab Popup & Floating Trust Card: Inspect Overview, Findings (with observed DNS evidence), AI Advisor (Ollama or deterministic offline triage), and History, plus export PDF or JSON reports.
- Self-Hosted Privacy: Communicates only the sender domain and optional DKIM selectors to the user's configured SecureMailScope FastAPI endpoint (default http://127.0.0.1:8000, configurable in Settings).
```
- **Extension Logo (`300×300` Required)**: [`store_assets/edge_store_logo_300x300.png`](../store_assets/edge_store_logo_300x300.png)
- **Screenshots (`1280×800`)**:
  1. [`store_assets/screenshot_1_overview_1280x800.png`](../store_assets/screenshot_1_overview_1280x800.png)
  2. [`store_assets/screenshot_2_findings_advisor_1280x800.png`](../store_assets/screenshot_2_findings_advisor_1280x800.png)
- **Small Promotional Tile (`440×280`, Optional)**: [`store_assets/promo_tile_small_440x280.png`](../store_assets/promo_tile_small_440x280.png)
- **Search Terms**: `email security, spf, dkim, dmarc, starttls, mta-sts, mail guard`

---

## 5. Notes for Certification (Testing Instructions)
Paste this into the **Notes for certification** box during submission:
```text
SecureMailScope Mail Guard connects to a user-configured SecureMailScope FastAPI backend (default http://127.0.0.1:8000, configurable via the Settings gear icon in the popup). Email message bodies and attachments are never collected; only the sender domain string and optional user-entered DKIM selectors are queried. Source code, backend Docker setup, and documentation are hosted at https://github.com/Tharun4743/SecureMailScope.
```
