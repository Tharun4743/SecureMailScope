const DEFAULT_SETTINGS = {
  apiBaseUrl: "https://tkmail.vercel.app",
  autoScan: true,
};

const DOMAIN_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;

const inflightByDomain = new Map();
const tabMemoryState = new Map();

function sanitizeUrl(url, fallback) {
  const cleaned = String(url || "").trim().replace(/\/+$/, "");
  if (!cleaned) return fallback;
  return /^https?:\/\//i.test(cleaned) ? cleaned : fallback;
}

function extractDomain(rawInput) {
  const raw = String(rawInput || "").trim();
  const angleMatch = raw.match(/<([^>\s]+@[^>\s]+)>/);
  const candidate = angleMatch ? angleMatch[1] : raw;
  const domainPart = candidate.includes("@") ? candidate.split("@").pop() : candidate;
  const cleaned = String(domainPart || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//i, "")
    .split("/")[0]
    .split(":")[0]
    .replace(/\.$/, "");
  return DOMAIN_REGEX.test(cleaned) ? cleaned : null;
}

async function getSettings() {
  const stored = await chrome.storage.local.get(["sms_settings"]);
  const merged = { ...DEFAULT_SETTINGS, ...(stored.sms_settings || {}) };
  merged.apiBaseUrl = sanitizeUrl(merged.apiBaseUrl, DEFAULT_SETTINGS.apiBaseUrl);
  merged.autoScan = merged.autoScan !== false;
  return merged;
}

async function saveSettings(partial) {
  const current = await getSettings();
  const next = {
    apiBaseUrl: sanitizeUrl(partial.apiBaseUrl, current.apiBaseUrl),
    autoScan: typeof partial.autoScan === "boolean" ? partial.autoScan : current.autoScan,
  };
  await chrome.storage.local.set({ sms_settings: next });
  return next;
}

async function setTabState(tabId, state) {
  if (!tabId) return;
  tabMemoryState.set(tabId, state);
  try {
    if (chrome.storage.session) {
      await chrome.storage.session.set({ [`tab_${tabId}`]: state });
    }
  } catch {
    // Session storage optional fallback
  }
  try {
    await chrome.tabs.sendMessage(tabId, { type: "STATE_UPDATED", tabId, state });
  } catch {
    // Non-webmail tabs do not host content script
  }
  try {
    await chrome.runtime.sendMessage({ type: "STATE_UPDATED", tabId, state });
  } catch {
    // Popup is only open while listening
  }
}

async function getTabState(tabId) {
  if (tabId && tabMemoryState.has(tabId)) {
    return tabMemoryState.get(tabId);
  }
  if (tabId && chrome.storage.session) {
    try {
      const data = await chrome.storage.session.get([`tab_${tabId}`]);
      if (data[`tab_${tabId}`]) {
        return data[`tab_${tabId}`];
      }
    } catch {
      // Ignore
    }
  }
  return null;
}

function updateToolbarBadge(tabId, state) {
  if (!tabId) return;
  try {
    if (state.scanning) {
      chrome.action.setBadgeText({ tabId, text: "..." });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#71717a" });
      return;
    }
    const score = state.scan?.overall_score;
    if (typeof score === "number") {
      const rounded = Math.round(score);
      let color = "#be123c";
      if (rounded >= 85) color = "#059669";
      else if (rounded >= 65) color = "#52525b";
      else if (rounded >= 45) color = "#d97706";
      chrome.action.setBadgeText({ tabId, text: String(rounded) });
      chrome.action.setBadgeBackgroundColor({ tabId, color });
      return;
    }
    if (state.error) {
      chrome.action.setBadgeText({ tabId, text: "!" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#be123c" });
      return;
    }
    chrome.action.setBadgeText({ tabId, text: "" });
  } catch {
    // Ignore closed tab badge update errors
  }
}

async function apiFetchJson(url, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);
  try {
    const resp = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
    });
    const text = await resp.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    return { ok: resp.ok, status: resp.status, data: json, rawText: text };
  } finally {
    clearTimeout(timeout);
  }
}

function isFreshScan(scan) {
  if (!scan || scan.status !== "COMPLETED") return false;
  const ts = scan.completed_at || scan.started_at || scan.created_at;
  if (!ts) return true;
  const ageMs = Date.now() - new Date(ts).getTime();
  return !Number.isNaN(ageMs) && ageMs >= 0 && ageMs < CACHE_TTL_MS;
}

async function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runOrFetchDomainAudit(domain, dkimSelectors, forceRefresh, settings) {
  const selectorList = Array.isArray(dkimSelectors) ? dkimSelectors.filter(Boolean) : [];
  const key = `${settings.apiBaseUrl}|${domain}|${selectorList.join(",")}`;

  if (!forceRefresh && selectorList.length === 0) {
    try {
      const cached = await apiFetchJson(
        `${settings.apiBaseUrl}/api/domains/${encodeURIComponent(domain)}/results`,
        { method: "GET" }
      );
      if (cached.ok && cached.data?.latest_scan && isFreshScan(cached.data.latest_scan)) {
        return { scan: cached.data.latest_scan, cached: true };
      }
    } catch {
      // Backend may be offline or 404; handle below
    }
  }

  if (inflightByDomain.has(key)) {
    return inflightByDomain.get(key);
  }

  const job = (async () => {
    const created = await apiFetchJson(`${settings.apiBaseUrl}/api/scans?async_scan=true`, {
      method: "POST",
      body: JSON.stringify({
        domain,
        dkim_selectors: selectorList,
        authorized_confirmation: true,
        run_ai_analysis: true,
      }),
    });

    if (!created.ok) {
      const detail = created.data?.detail || created.rawText || `HTTP ${created.status}`;
      throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    }

    let current = created.data;
    for (let i = 0; i < 45; i += 1) {
      if (current.status === "COMPLETED" || current.status === "FAILED") {
        break;
      }
      await sleep(900);
      const polled = await apiFetchJson(`${settings.apiBaseUrl}/api/scans/${current.id}`, {
        method: "GET",
      });
      if (polled.ok && polled.data) {
        current = polled.data;
      }
    }
    return { scan: current, cached: false };
  })();

  inflightByDomain.set(key, job);
  try {
    return await job;
  } finally {
    inflightByDomain.delete(key);
  }
}

async function handleAuditForTab(tabId, { senderEmail, domain, dkimSelectors, forceRefresh }) {
  const settings = await getSettings();
  const baseState = {
    senderEmail: senderEmail || null,
    domain,
    dkimSelectors: Array.isArray(dkimSelectors) ? dkimSelectors : [],
    scanning: true,
    scan: null,
    error: null,
    cached: false,
    updatedAt: Date.now(),
  };
  await setTabState(tabId, baseState);
  updateToolbarBadge(tabId, baseState);

  if (!forceRefresh && !settings.autoScan) {
    try {
      const cached = await apiFetchJson(
        `${settings.apiBaseUrl}/api/domains/${encodeURIComponent(domain)}/results`,
        { method: "GET" }
      );
      if (cached.ok && cached.data?.latest_scan) {
        const doneState = {
          ...baseState,
          scanning: false,
          scan: cached.data.latest_scan,
          cached: true,
          updatedAt: Date.now(),
        };
        await setTabState(tabId, doneState);
        updateToolbarBadge(tabId, doneState);
        return doneState;
      }
    } catch {
      // Ignore if unreachable
    }
    const pausedState = { ...baseState, scanning: false, scan: null, error: null, updatedAt: Date.now() };
    await setTabState(tabId, pausedState);
    updateToolbarBadge(tabId, pausedState);
    return pausedState;
  }

  try {
    const res = await runOrFetchDomainAudit(domain, dkimSelectors, forceRefresh, settings);
    const doneState = {
      ...baseState,
      scanning: false,
      scan: res.scan,
      cached: res.cached,
      error:
        res.scan?.status === "FAILED"
          ? res.scan.error_message || "Scan failed"
          : res.scan?.status !== "COMPLETED"
            ? "Scan timed out while still in progress."
            : null,
      updatedAt: Date.now(),
    };
    await setTabState(tabId, doneState);
    updateToolbarBadge(tabId, doneState);
    return doneState;
  } catch (err) {
    const msg =
      err?.name === "AbortError"
        ? "SecureMailScope API timed out."
        : err?.message?.includes("Failed to fetch")
          ? `Cannot connect to SecureMailScope API at ${settings.apiBaseUrl}`
          : err?.message || "Audit request failed.";
    const errState = {
      ...baseState,
      scanning: false,
      scan: null,
      error: msg,
      updatedAt: Date.now(),
    };
    await setTabState(tabId, errState);
    updateToolbarBadge(tabId, errState);
    return errState;
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = message?.tabId || sender?.tab?.id;

  if (message?.type === "EMAIL_DETECTED") {
    const domain = extractDomain(message.domain || message.senderEmail);
    if (!domain) {
      sendResponse({ ok: false, error: "Invalid sender domain." });
      return false;
    }
    handleAuditForTab(tabId, {
      senderEmail: message.senderEmail,
      domain,
      dkimSelectors: message.dkimSelector ? [message.dkimSelector] : [],
      forceRefresh: Boolean(message.forceRefresh),
    })
      .then((state) => sendResponse({ ok: true, state }))
      .catch((err) => sendResponse({ ok: false, error: err?.message || "Failed" }));
    return true;
  }

  if (message?.type === "MANUAL_SCAN") {
    const domain = extractDomain(message.input);
    if (!domain) {
      sendResponse({ ok: false, error: "Enter a valid domain or email (e.g., example.org or user@example.org)." });
      return false;
    }
    const selectors = Array.isArray(message.dkimSelectors) ? message.dkimSelectors : [];
    handleAuditForTab(tabId, {
      senderEmail: message.input.includes("@") ? message.input.trim() : null,
      domain,
      dkimSelectors: selectors,
      forceRefresh: Boolean(message.forceRefresh ?? true),
    })
      .then((state) => sendResponse({ ok: true, state }))
      .catch((err) => sendResponse({ ok: false, error: err?.message || "Failed" }));
    return true;
  }

  if (message?.type === "GET_TAB_STATE") {
    (async () => {
      const settings = await getSettings();
      let health = null;
      if (!message.skipHealth) {
        try {
          const h = await apiFetchJson(`${settings.apiBaseUrl}/api/health`, { method: "GET" });
          if (h.ok) health = h.data;
        } catch {
          health = null;
        }
      }
      const state = await getTabState(tabId);
      sendResponse({ ok: true, settings, health, state });
    })();
    return true;
  }

  if (message?.type === "SAVE_SETTINGS") {
    saveSettings(message.settings || {})
      .then((settings) => sendResponse({ ok: true, settings }))
      .catch((err) => sendResponse({ ok: false, error: err?.message || "Save failed" }));
    return true;
  }

  return false;
});
