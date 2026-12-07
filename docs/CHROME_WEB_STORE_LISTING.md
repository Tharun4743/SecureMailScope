# Chrome Web Store Submission Guide — SecureMailScope Mail Guard

Complete copy-paste specification for submitting **`store_assets/SecureMailScope-Mail-Guard-v1.0.0.zip`** to the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole).

---

## 1. Store Listing Fields

- **Title** (`manifest.json` `name`): `SecureMailScope Mail Guard`
- **Summary (Short Description — 107 / 132 chars max)**:
  `Audit email sender domains in Gmail & Outlook for SPF, DKIM, DMARC, STARTTLS, and MTA-STS security posture.`
- **Category**: `Privacy & Security` *(or `Developer Tools`)*
- **Language**: `English`
- **Detailed Description**:
```text
SecureMailScope Mail Guard audits email sender domains directly inside Gmail and Outlook Web to verify transport and domain authentication posture without reading or uploading email message bodies.

Key Capabilities:
• Automatic Sender Domain Detection: Identifies the active sender domain when opening an email thread in Gmail (mail.google.com) or Outlook Web (outlook.live.com, outlook.office.com, outlook.office365.com).
• Real-Time 5-Pillar Cryptographic Audit: Queries your configured SecureMailScope FastAPI backend to evaluate SPF, DKIM, DMARC, SMTP STARTTLS / MTA-STS / TLS-RPT / DANE, and cryptographic key strength, returning a 0–100 score.
• Honest Incomplete-Telemetry Reporting: Unreachable ports (such as ISP-blocked TCP port 25) or unguessed DKIM selectors are transparently surfaced as NOT TESTED or UNKNOWN — never credited as passing.
• Floating Trust Card & Toolbar Badge: Shows live status chips and top findings right inside webmail alongside an interactive 4-tab popup (Overview, Findings, AI Advisor, History).
• Evidence-Grounded AI Advisor & Report Export: Generates grounded remediation steps (Ollama or deterministic offline fallback) and exports PDF or JSON audit reports.

Privacy & Backend Configuration:
Only the sender domain name and optional user-entered DKIM selector names are sent to your configured SecureMailScope backend URL (default http://127.0.0.1:8000 for local self-hosted FastAPI instances, or any custom HTTPS backend configured in Extension Settings). Email bodies and attachments are never collected.
```

---

## 2. Privacy Practices & Permission Justifications

- **Single Purpose Description**:
  `Evaluates cryptographic transport and domain authentication posture (SPF, DKIM, DMARC, TLS/MTA-STS, and certificates) for sender domains encountered in Gmail and Outlook Web or entered manually by the user.`

- **`host_permissions` Justification (`mail.google.com`, `outlook.live.com`, `outlook.office.com`, `outlook.office365.com`, backend URL)**:
  `Content scripts run exclusively on supported webmail interfaces (Gmail and Outlook Web) to read the displayed sender domain header of the currently viewed message and render an isolated Shadow-DOM posture card. Backend host permission allows the service worker and popup to communicate with the SecureMailScope posture analysis API.`

- **`optional_host_permissions` Justification (`https://*/*`, `http://*/*`)**:
  `Allows users and organizations running self-hosted SecureMailScope FastAPI servers on custom domains or ports to configure their backend API base URL in extension settings without hardcoding third-party servers.`

- **`storage` Justification**:
  `Stores user preferences (configured backend API URL and auto-audit toggle in chrome.storage.local), caches per-domain assessment summaries locally for up to 24 hours, and tracks active tab scan status in chrome.storage.session.`

- **`activeTab` & `scripting` Justification**:
  `Used on explicit user click inside the extension popup to query the active tab and extract the current sender address/domain when refreshing or initiating a manual domain audit from supported webmail views.`

- **Remote Code**: `No, I am not using Remote code` *(all JavaScript, CSS, and HTML execute strictly from files bundled inside the ZIP).*

- **Data Usage Disclosures**:
  - Check **Website content** / **User activity** ONLY to the extent sender domain/email-header identifiers are read from the active webmail message when auditing is enabled — or certify accurately per Chrome Dev Console definitions that only sender domain identifiers are sent to the user's configured backend, with **Zero selling**, **Zero ad targeting**, **Zero creditworthiness use**, and full **Limited Use** compliance.
- **Privacy Policy URL**:
  `https://github.com/Tharun4743/SecureMailScope/blob/main/PRIVACY_POLICY.md` *(ensure `PRIVACY_POLICY.md` is pushed to `main` before submitting!).*

---

## 3. Store Graphic Assets & Upload Package

Generated under `store_assets/` (excluded from runtime `.zip`):
- **Upload ZIP**: `store_assets/SecureMailScope-Mail-Guard-v1.0.0.zip` *(contains strictly `manifest.json`, `background.js`, `content.js`, `popup.html`, `popup.css`, `popup.js`, `icons/*` — excludes `README.md`)*
- **Screenshots (`1280×800` RGB PNG)**:
  - `store_assets/screenshot_1_overview_1280x800.png`
  - `store_assets/screenshot_2_findings_advisor_1280x800.png`
- **Small Promo Tile (`440×280` RGB PNG)**: `store_assets/promo_tile_small_440x280.png`
- **Store Icon**: `extension/icons/icon128.png` (`128×128`)

---

## 4. Before Clicking "Submit for Review"

1. **Hosted HTTPS Backend Check**: Currently the ZIP defaults `apiBaseUrl` to `http://127.0.0.1:8000` (local FastAPI). Before public submission:
   - Either deploy `backend/` over HTTPS (e.g., Render), update `"http://127.0.0.1:8000"` -> `"https://your-backend.onrender.com"` in `extension/manifest.json`, `extension/background.js`, `extension/popup.js`, and `extension/content.js`, and rebuild the `.zip`, **OR** provide reviewer instructions explaining how to inspect against your hosted/demo endpoint under **Testing Instructions** in the Developer Dashboard.
2. **Push `PRIVACY_POLICY.md` to `main`** on GitHub so the Privacy Policy URL resolves cleanly with HTTP 200.
3. Complete Google **2-Step Verification** and the one-time **USD 5** Chrome Web Store developer registration fee at the [Developer Dashboard](https://chrome.google.com/webstore/devconsole).
