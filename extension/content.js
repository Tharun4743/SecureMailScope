(() => {
  const WIDGET_VERSION = "2-light";
  if (window.__SMS_MAIL_GUARD_VERSION__ === WIDGET_VERSION) {
    window.dispatchEvent(new CustomEvent("sms-reinspect-email"));
    return;
  }
  window.__SMS_MAIL_GUARD_VERSION__ = WIDGET_VERSION;
  window.__SMS_MAIL_GUARD_LOADED__ = true;

  // Replace any stale pre-upgrade widget DOM on open tabs
  const staleRoot = document.getElementById("sms-mail-guard-root");
  if (staleRoot && staleRoot.dataset.smsVersion !== WIDGET_VERSION) {
    staleRoot.remove();
  }

  const EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;
  const DEFAULT_API_URL = "https://tkmail.vercel.app";

  let lastSignature = "";
  let currentDomain = "";
  let debounceTimer = null;
  let maxWaitTimer = null;
  let dismissedSignature = "";
  let minimized = false;
  let detailsExpanded = false;
  let apiBaseUrl = DEFAULT_API_URL;
  let currentState = null;

  function safeHttpUrl(url, fallback) {
    const cleaned = String(url || "").trim().replace(/\/+$/, "");
    return /^https?:\/\//i.test(cleaned) ? cleaned : fallback;
  }

  chrome.storage?.local?.get(["sms_settings"], (res) => {
    const url = res?.sms_settings?.apiBaseUrl;
    if (url) apiBaseUrl = safeHttpUrl(url, DEFAULT_API_URL);
  });

  chrome.storage?.onChanged?.addListener((changes, areaName) => {
    if (areaName === "local" && changes.sms_settings?.newValue?.apiBaseUrl) {
      apiBaseUrl = safeHttpUrl(changes.sms_settings.newValue.apiBaseUrl, DEFAULT_API_URL);
      if (currentState) renderWidget(currentState);
    }
  });

  chrome.runtime?.onMessage?.addListener((msg) => {
    if (msg?.type === "STATE_UPDATED" && msg.state?.domain) {
      if (currentDomain && msg.state.domain !== currentDomain) {
        dismissedSignature = "";
        detailsExpanded = false;
      }
      currentDomain = msg.state.domain;
      renderWidget(msg.state);
    }
  });

  function isElementVisible(el) {
    if (!el || !el.isConnected) return false;
    if (el.closest('[hidden], [aria-hidden="true"]')) return false;
    const style = window.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0 && el.getClientRects().length > 0;
  }

  function getVisibleMainContainer() {
    const mains = Array.from(document.querySelectorAll('[role="main"]'));
    for (let i = mains.length - 1; i >= 0; i -= 1) {
      if (isElementVisible(mains[i])) return mains[i];
    }
    return document.body;
  }

  function isValidEmail(email) {
    if (!email || typeof email !== "string") return false;
    return EMAIL_RE.test(email.trim().toLowerCase());
  }

  function extractGmailMessageContext() {
    const main = getVisibleMainContainer();
    if (!main) return null;

    const senderSelectors = [
      "div[data-message-id] span.gD[email]",
      "div[data-legacy-message-id] span.gD[email]",
      ".adn.ads span.gD[email]",
      "span.gD[email]",
      "h3.iw span[email]",
      "h3 span[email]",
    ];

    for (const sel of senderSelectors) {
      const nodes = Array.from(main.querySelectorAll(sel));
      for (let i = nodes.length - 1; i >= 0; i -= 1) {
        const node = nodes[i];
        if (!isElementVisible(node)) continue;
        if (node.closest('[aria-label*="Google Account" i], .g2, tr.zA')) continue;
        const email = node.getAttribute("email")?.trim() || node.getAttribute("data-hovercard-id")?.trim();
        if (isValidEmail(email)) {
          const msgWrap = node.closest("[data-message-id], [data-legacy-message-id]");
          const msgId =
            msgWrap?.getAttribute("data-message-id") ||
            msgWrap?.getAttribute("data-legacy-message-id") ||
            location.hash;
          const clean = email.toLowerCase();
          return { senderEmail: clean, msgKey: `${location.hash}|${msgId}|${clean}` };
        }
      }
    }

    const hoverNodes = Array.from(
      main.querySelectorAll(
        "div[data-message-id] span[data-hovercard-id*='@'], div[data-legacy-message-id] span[data-hovercard-id*='@'], .adn.ads span[data-hovercard-id*='@'], h3.iw span[data-hovercard-id*='@']"
      )
    );
    for (let i = hoverNodes.length - 1; i >= 0; i -= 1) {
      const node = hoverNodes[i];
      if (!isElementVisible(node)) continue;
      if (node.closest('[aria-label*="Google Account" i], .g2, tr.zA')) continue;
      const email = node.getAttribute("data-hovercard-id")?.trim();
      if (isValidEmail(email)) {
        const clean = email.toLowerCase();
        return { senderEmail: clean, msgKey: `${location.hash}|${clean}` };
      }
    }
    return null;
  }

  function extractOutlookMessageContext() {
    const main = getVisibleMainContainer();
    if (!main) return null;

    const candidates = main.querySelectorAll(
      '[data-testid*="sender" i], [aria-label*="From:" i] [title*="@"], [aria-label*="@"], [title*="@"]'
    );
    for (const el of candidates) {
      if (!isElementVisible(el)) continue;
      const text = el.getAttribute("title") || el.getAttribute("aria-label") || el.textContent || "";
      const m = text.match(EMAIL_RE);
      if (m && isValidEmail(m[0])) {
        const clean = m[0].toLowerCase();
        return { senderEmail: clean, msgKey: `${location.pathname}${location.search}|${clean}` };
      }
    }
    return null;
  }

  function detectActiveEmail() {
    const host = location.hostname.toLowerCase();
    if (host.includes("mail.google.com")) {
      return extractGmailMessageContext();
    }
    if (host.includes("outlook.")) {
      return extractOutlookMessageContext();
    }
    return null;
  }

  function getOrCreateRoot() {
    let hostEl = document.getElementById("sms-mail-guard-root");
    if (!hostEl) {
      hostEl = document.createElement("div");
      hostEl.id = "sms-mail-guard-root";
      hostEl.dataset.smsVersion = WIDGET_VERSION;
      hostEl.style.position = "fixed";
      hostEl.style.bottom = "18px";
      hostEl.style.right = "18px";
      hostEl.style.zIndex = "2147483640";
      document.documentElement.appendChild(hostEl);
      const shadow = hostEl.attachShadow({ mode: "open" });
      const style = document.createElement("style");
      style.textContent = `
        :host {
          all: initial;
          color-scheme: light;
          font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, Arial, sans-serif;
        }
        .card {
          width: 350px;
          background: #ffffff;
          color: #18181b;
          border: 1px solid #e4e4e7;
          border-radius: 12px;
          box-shadow: 0 10px 28px rgba(24, 24, 27, 0.12);
          overflow: hidden;
          font-size: 12.5px;
          line-height: 1.45;
        }
        .hdr {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 8px;
          padding: 9px 12px;
          background: #fafafa;
          border-bottom: 1px solid #e4e4e7;
        }
        .brand { display: flex; align-items: center; gap: 8px; min-width: 0; }
        .logo {
          width: 24px; height: 24px; border-radius: 7px;
          background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0;
          display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: 12px; flex-shrink: 0;
        }
        .title { font-weight: 700; font-size: 13px; white-space: nowrap; color: #18181b; }
        .icon-btn {
          border: none; background: transparent; color: #71717a; cursor: pointer;
          padding: 2px 7px; border-radius: 6px; font-size: 14px; font-weight: 700;
        }
        .icon-btn:hover { background: #f4f4f5; color: #18181b; }
        .body { padding: 11px 12px; display: flex; flex-direction: column; gap: 9px; background: #ffffff; }
        .row { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
        .domain {
          font-family: Consolas, "Courier New", ui-monospace, monospace;
          font-weight: 700; font-size: 13.5px; color: #18181b;
          overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
        }
        .sub { font-size: 11.5px; color: #71717a; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .score-pill {
          font-family: Consolas, "Courier New", ui-monospace, monospace;
          font-variant-numeric: tabular-nums; font-weight: 700; font-size: 12.5px;
          padding: 4px 10px; border-radius: 9999px; flex-shrink: 0;
        }
        .score-pass { background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }
        .score-mid { background: #f4f4f5; color: #18181b; border: 1px solid #d4d4d8; }
        .score-warn { background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }
        .score-fail { background: #fef2f2; color: #be123c; border: 1px solid #fecaca; }
        .chips { display: flex; flex-wrap: wrap; gap: 5px; }
        .chip {
          font-family: Consolas, "Courier New", ui-monospace, monospace;
          font-size: 11px; font-weight: 700; padding: 2px 7px; border-radius: 6px;
          background: #fafafa; border: 1px solid #e4e4e7; color: #52525b;
        }
        .chip-pass { color: #047857; border-color: #a7f3d0; background: #ecfdf5; }
        .chip-fail { color: #be123c; border-color: #fecaca; background: #fef2f2; }
        .chip-warn { color: #b45309; border-color: #fde68a; background: #fffbeb; }
        .details-box {
          display: flex; flex-direction: column; gap: 6px; max-height: 175px; overflow-y: auto;
          border-top: 1px solid #e4e4e7; padding-top: 8px;
        }
        .finding-row {
          background: #fafafa; border: 1px solid #e4e4e7; border-radius: 7px; padding: 7px 9px;
          font-size: 11.5px; line-height: 1.45; color: #27272a;
          display: flex; flex-direction: column; gap: 3px;
        }
        .finding-meta {
          display: flex; align-items: center; gap: 6px; font-size: 11px; font-weight: 700; color: #52525b;
        }
        .finding-row strong { color: #18181b; font-size: 12px; }
        .actions { display: flex; gap: 6px; padding-top: 2px; }
        .btn {
          flex: 1; height: 31px; border-radius: 7px; font-size: 12px; font-weight: 600; cursor: pointer;
          display: inline-flex; align-items: center; justify-content: center; text-decoration: none;
          border: 1px solid transparent; font-family: inherit;
        }
        .btn-pri { background: #059669; color: #ffffff; border-color: #059669; }
        .btn-pri:hover { background: #047857; }
        .btn-sec { background: #ffffff; color: #18181b; border-color: #d4d4d8; }
        .btn-sec:hover { background: #f4f4f5; }
        .btn:disabled { opacity: 0.55; cursor: not-allowed; }
        .err { color: #be123c; font-size: 11.5px; font-weight: 600; line-height: 1.4; }
      `;
      const container = document.createElement("div");
      container.id = "sms-container";
      shadow.appendChild(style);
      shadow.appendChild(container);
    }
    return hostEl;
  }

  function scoreBadgeClass(score) {
    if (typeof score !== "number") return "score-mid";
    if (score >= 85) return "score-pass";
    if (score >= 65) return "score-mid";
    if (score >= 45) return "score-warn";
    return "score-fail";
  }

  function statusChipClass(st) {
    if (st === "PASS") return "chip-pass";
    if (st === "FAIL") return "chip-fail";
    if (st === "WARNING") return "chip-warn";
    return "";
  }

  function shortStatus(st) {
    if (st === "NOT TESTED") return "N/T";
    if (st === "WARNING") return "WARN";
    return st || "—";
  }

  function renderWidget(state) {
    currentState = state;
    const dismissKey = lastSignature || state?.domain || "";
    if (!state || !state.domain || (dismissedSignature && dismissedSignature === dismissKey)) {
      const existing = document.getElementById("sms-mail-guard-root");
      if (existing) existing.style.display = "none";
      return;
    }

    const root = getOrCreateRoot();
    root.style.display = "block";
    const container = root.shadowRoot.getElementById("sms-container");
    container.replaceChildren();

    const card = document.createElement("div");
    card.className = "card";

    const hdr = document.createElement("div");
    hdr.className = "hdr";

    const brand = document.createElement("div");
    brand.className = "brand";
    const logo = document.createElement("div");
    logo.className = "logo";
    logo.textContent = "S";
    const title = document.createElement("div");
    title.className = "title";
    title.textContent = "SecureMailScope";
    brand.append(logo, title);

    const ctrls = document.createElement("div");
    const minBtn = document.createElement("button");
    minBtn.type = "button";
    minBtn.className = "icon-btn";
    minBtn.textContent = minimized ? "+" : "−";
    minBtn.title = minimized ? "Expand" : "Minimize";
    minBtn.addEventListener("click", () => {
      minimized = !minimized;
      renderWidget(currentState);
    });

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "icon-btn";
    closeBtn.textContent = "×";
    closeBtn.title = "Dismiss for this email";
    closeBtn.addEventListener("click", () => {
      dismissedSignature = lastSignature || currentState?.domain || "dismissed";
      renderWidget(currentState);
    });
    ctrls.append(minBtn, closeBtn);
    hdr.append(brand, ctrls);
    card.appendChild(hdr);

    if (!minimized) {
      const body = document.createElement("div");
      body.className = "body";

      const topRow = document.createElement("div");
      topRow.className = "row";

      const meta = document.createElement("div");
      meta.style.minWidth = "0";
      const domEl = document.createElement("div");
      domEl.className = "domain";
      domEl.textContent = state.domain;
      const emailEl = document.createElement("div");
      emailEl.className = "sub";
      emailEl.textContent = state.senderEmail || "Detected sender";
      meta.append(domEl, emailEl);

      const pill = document.createElement("span");
      if (state.scanning) {
        pill.className = "score-pill score-mid";
        pill.textContent = "Auditing...";
      } else if (state.scan && typeof state.scan.overall_score === "number") {
        pill.className = `score-pill ${scoreBadgeClass(state.scan.overall_score)}`;
        pill.textContent = `${state.scan.overall_score.toFixed(1).replace(/\.0$/, "")}/100`;
      } else if (state.error) {
        pill.className = "score-pill score-fail";
        pill.textContent = "Error";
      } else {
        pill.className = "score-pill score-mid";
        pill.textContent = "Ready";
      }
      topRow.append(meta, pill);
      body.appendChild(topRow);

      if (state.scan) {
        const cov = state.scan.scoring_methodology?.coverage_percent;
        const covTxt = typeof cov === "number" && cov < 100 ? ` • ${cov}% coverage` : "";
        const riskLine = document.createElement("div");
        riskLine.className = "sub";
        riskLine.textContent = `${state.scan.risk_level || state.scan.status}${covTxt}${state.cached ? " • Cached <24h" : " • Live Audit"}`;
        body.appendChild(riskLine);

        const chips = document.createElement("div");
        chips.className = "chips";
        const mods = state.scan.modules_status || {};
        for (const modName of ["SPF", "DKIM", "DMARC", "TLS", "Cryptographic"]) {
          const st = mods[modName] || "—";
          const chip = document.createElement("span");
          chip.className = `chip ${statusChipClass(st)}`;
          chip.textContent = `${modName === "Cryptographic" ? "Crypto" : modName}: ${shortStatus(st)}`;
          chips.appendChild(chip);
        }
        body.appendChild(chips);

        if (detailsExpanded) {
          const detailsBox = document.createElement("div");
          detailsBox.className = "details-box";
          const actionable = (state.scan.findings || []).filter(
            (f) => f.status === "FAIL" || f.status === "WARNING"
          );
          const displayList = actionable.length > 0 ? actionable.slice(0, 5) : (state.scan.findings || []).slice(0, 3);
          for (const f of displayList) {
            const fRow = document.createElement("div");
            fRow.className = "finding-row";
            const fMeta = document.createElement("div");
            fMeta.className = "finding-meta";
            fMeta.textContent = `${f.module_name} • ${f.severity} • ${f.status}`;
            const strong = document.createElement("strong");
            strong.textContent = f.title;
            const fix = document.createElement("div");
            fix.textContent = f.recommended_remediation || f.technical_explanation || "";
            fRow.append(fMeta, strong, fix);
            detailsBox.appendChild(fRow);
          }
          body.appendChild(detailsBox);
        }
      } else if (state.error) {
        const errEl = document.createElement("div");
        errEl.className = "err";
        errEl.textContent = state.error;
        body.appendChild(errEl);
      } else if (state.scanning) {
        const waitEl = document.createElement("div");
        waitEl.className = "sub";
        waitEl.textContent = "Checking SPF, DKIM, DMARC & TLS posture...";
        body.appendChild(waitEl);
      }

      const actions = document.createElement("div");
      actions.className = "actions";

      const rescanBtn = document.createElement("button");
      rescanBtn.type = "button";
      rescanBtn.className = "btn btn-sec";
      rescanBtn.textContent = state.scanning ? "Scanning..." : "Re-Scan";
      rescanBtn.disabled = Boolean(state.scanning);
      rescanBtn.addEventListener("click", () => {
        triggerEmailAudit({ senderEmail: state.senderEmail, domain: state.domain, forceRefresh: true });
      });
      actions.appendChild(rescanBtn);

      if (state.scan?.id) {
        const detailsBtn = document.createElement("button");
        detailsBtn.type = "button";
        detailsBtn.className = "btn btn-sec";
        detailsBtn.textContent = detailsExpanded ? "Hide" : "Findings";
        detailsBtn.addEventListener("click", () => {
          detailsExpanded = !detailsExpanded;
          renderWidget(currentState);
        });
        actions.appendChild(detailsBtn);

        const pdfLink = document.createElement("a");
        pdfLink.className = "btn btn-pri";
        pdfLink.target = "_blank";
        pdfLink.rel = "noopener noreferrer";
        pdfLink.href = `${safeHttpUrl(apiBaseUrl, DEFAULT_API_URL)}/api/reports/${encodeURIComponent(state.scan.id)}/pdf`;
        pdfLink.textContent = "PDF";
        actions.appendChild(pdfLink);
      }

      body.appendChild(actions);
      card.appendChild(body);
    }

    container.appendChild(card);
  }

  function triggerEmailAudit({ senderEmail, domain, forceRefresh }) {
    currentDomain = domain;
    renderWidget({ senderEmail, domain, scanning: true, scan: null, error: null });
    try {
      chrome.runtime.sendMessage(
        { type: "EMAIL_DETECTED", senderEmail, domain, forceRefresh },
        (response) => {
          if (chrome.runtime.lastError) return;
          if (response?.ok && response.state) {
            if (!currentDomain || currentDomain === response.state.domain) {
              renderWidget(response.state);
            }
          } else if (response?.error) {
            renderWidget({ senderEmail, domain, scanning: false, scan: null, error: response.error });
          }
        }
      );
    } catch {
      // Extension context invalidated on reload
    }
  }

  function inspectNow() {
    if (debounceTimer) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    if (maxWaitTimer) {
      clearTimeout(maxWaitTimer);
      maxWaitTimer = null;
    }
    const ctx = detectActiveEmail();
    if (!ctx) return;
    if (ctx.msgKey === lastSignature) return;
    lastSignature = ctx.msgKey;
    dismissedSignature = "";
    detailsExpanded = false;
    const domain = ctx.senderEmail.split("@").pop();
    triggerEmailAudit({ senderEmail: ctx.senderEmail, domain, forceRefresh: false });
  }

  function scheduleInspect(delayMs = 350) {
    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(inspectNow, delayMs);
    if (!maxWaitTimer) {
      maxWaitTimer = setTimeout(inspectNow, 800);
    }
  }

  const observer = new MutationObserver((mutations) => {
    const onlyOwnWidget = mutations.every(
      (m) => m.target?.id === "sms-mail-guard-root" || m.target?.closest?.("#sms-mail-guard-root")
    );
    if (onlyOwnWidget) return;
    scheduleInspect(350);
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });

  window.addEventListener("hashchange", () => scheduleInspect(150));
  window.addEventListener("popstate", () => scheduleInspect(150));
  window.addEventListener("focus", () => scheduleInspect(200));
  document.addEventListener("click", () => {
    scheduleInspect(250);
    setTimeout(() => scheduleInspect(150), 750);
  });
  window.addEventListener("sms-reinspect-email", () => {
    lastSignature = "";
    inspectNow();
  });
  scheduleInspect(250);
})();
