# Privacy Policy — SecureMailScope Mail Guard

**Effective Date:** December 7, 2026  
**Publisher / Developer:** Tharunkumar K (`tharunkumark42007@gmail.com`)  
**Repository:** [https://github.com/Tharun4743/SecureMailScope](https://github.com/Tharun4743/SecureMailScope)

---

## 1. Overview & Single Purpose

**SecureMailScope Mail Guard** is a Manifest V3 browser extension designed for one single purpose: evaluating the cryptographic transport and domain authentication posture (`SPF`, `DKIM`, `DMARC`, `SMTP STARTTLS`, `MTA-STS`, `TLS-RPT`, `DANE/TLSA`, and certificate metadata) of email sender domains in **Gmail** and **Outlook Web** or via manual domain lookup.

---

## 2. Information Processed

When you view an email thread on supported webmail pages (`mail.google.com`, `outlook.live.com`, `outlook.office.com`, `outlook.office365.com`) or manually submit a domain in the extension popup:

1. **Sender Domain & Email Domain Suffix**: The extension inspects DOM sender attributes on the active webmail message strictly to extract the sender domain name (or user-entered email/domain string) and optional DKIM selector names.
2. **Local Extension Preferences (`chrome.storage.local` & `chrome.storage.session`)**: Stores your configured backend API URL (`apiBaseUrl`), auto-scan toggle (`autoScan`), cached per-domain posture scores (up to 24 hours), and active tab scan status locally in your browser.
3. **API Requests to Configured Backend**: The extracted domain string (and optional DKIM selector hints) is sent via HTTP/HTTPS exclusively to the **SecureMailScope API endpoint configured in Settings** (defaulting to local `http://127.0.0.1:8000` unless you configure a hosted SecureMailScope server URL).

---

## 3. Data We Do NOT Collect or Transmit

- **No Email Message Bodies or Attachments**: The extension does **not** extract, transmit, log, or store email body text, subject lines, contact lists, inbox indexes, or file attachments.
- **No Browsing History Outside Webmail**: Content scripts execute only on declared Gmail and Outlook Web domains (`mail.google.com`, `outlook.live.com`, `outlook.office.com`, `outlook.office365.com`).
- **No Advertising, Tracking, or Third-Party Brokers**: SecureMailScope Mail Guard contains zero third-party analytics trackers, zero advertisements, and never sells or transfers user data to third parties.

---

## 4. Chrome Web Store Limited Use Compliance

The use and transfer of information received from Google APIs or active browser tabs by SecureMailScope Mail Guard strictly adheres to the **Chrome Web Store User Data Policy**, including all **Limited Use** requirements. Data is processed solely to provide user-facing cryptographic security posture scores, remediation findings, and downloadable compliance reports (PDF/JSON) requested by the user.

---

## 5. Data Control & Removal

- Toggle **Auto-audit sender** OFF at any time inside Extension Settings (`⚙`).
- Clear locally cached scan history and settings by removing the extension or clearing extension storage in Chrome (`chrome://settings`).

---

## 6. Contact

For privacy questions or data inquiries, contact:  
**Tharunkumar K** — [tharunkumark42007@gmail.com](mailto:tharunkumark42007@gmail.com)
