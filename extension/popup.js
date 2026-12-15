let activeTabId = null;
let currentSettings = {
  apiBaseUrl: "https://tkmail.vercel.app",
  autoScan: true,
};
let currentState = null;
let activeTab = "overview";
let findingsFilter = "all";
let pollTimer = null;

const healthPill = document.getElementById("health-pill");
const settingsBtn = document.getElementById("settings-btn");
const settingsPanel = document.getElementById("settings-panel");
const apiUrlInput = document.getElementById("api-url-input");
const autoScanCheckbox = document.getElementById("auto-scan-checkbox");
const saveSettingsBtn = document.getElementById("save-settings-btn");
const settingsMsg = document.getElementById("settings-msg");

const auditForm = document.getElementById("audit-form");
const domainInput = document.getElementById("domain-input");
const selectorsInput = document.getElementById("selectors-input");
const auditBtn = document.getElementById("audit-btn");
const detectedContext = document.getElementById("detected-context");
const errorBox = document.getElementById("error-box");

const resultHeader = document.getElementById("result-header");
const resultDomain = document.getElementById("result-domain");
const resultMeta = document.getElementById("result-meta");
const scoreBox = document.getElementById("score-box");
const coverageNote = document.getElementById("coverage-note");

const emptyOverview = document.getElementById("empty-overview");
const moduleChips = document.getElementById("module-chips");
const overviewPreview = document.getElementById("overview-preview");
const limitationsBox = document.getElementById("limitations-box");
const overviewActions = document.getElementById("overview-actions");

const rescanBtn = document.getElementById("rescan-btn");
const downloadJsonBtn = document.getElementById("download-json-btn");
const downloadPdfBtn = document.getElementById("download-pdf-btn");

const findingsFullList = document.getElementById("findings-full-list");
const aiModeBadge = document.getElementById("ai-mode-badge");
const runAiBtn = document.getElementById("run-ai-btn");
const aiContent = document.getElementById("ai-content");
const refreshHistoryBtn = document.getElementById("refresh-history-btn");
const historyList = document.getElementById("history-list");

function statusCssKey(st) {
  return String(st || "UNKNOWN").replace(/\s+/g, "_");
}

function shortStatusLabel(st) {
  if (st === "NOT TESTED") return "N/T";
  if (st === "WARNING") return "WARN";
  return st || "—";
}

function parseSelectorsInput() {
  return String(selectorsInput.value || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function createChevronSvg(isOpen) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("width", "14");
  svg.setAttribute("height", "14");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2.2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.classList.add("chevron-icon");
  if (isOpen) svg.classList.add("open");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", "m9 18 6-6-6-6");
  svg.appendChild(path);
  return svg;
}

function formatLimitations(limitations) {
  if (!Array.isArray(limitations) || limitations.length === 0) return "";
  const seen = new Set();
  const clean = [];
  for (const raw of limitations) {
    const txt = String(raw || "").trim();
    if (!txt) continue;
    // Condense verbose certificate notice when port 25 error is already listed
    if (txt.startsWith("No SMTP peer certificate could be collected") && clean.some((c) => c.includes("port 25"))) {
      continue;
    }
    const norm = txt.toLowerCase();
    if (!seen.has(norm)) {
      seen.add(norm);
      clean.push(txt);
    }
  }
  return clean.join(" • ");
}

function copyTextWithFeedback(text, btn) {
  if (!navigator.clipboard) return;
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(() => {
      btn.textContent = orig;
    }, 1200);
  }).catch(() => {});
}

function setScoreBox(score, scanning, scanObj) {
  scoreBox.className = "score-box";
  coverageNote.classList.add("hidden");
  if (scanning) {
    scoreBox.textContent = "...";
    scoreBox.classList.add("score-mid");
    return;
  }
  if (typeof score !== "number") {
    scoreBox.textContent = "N/A";
    scoreBox.classList.add("score-mid");
    return;
  }
  const rounded = Math.round(score);
  scoreBox.textContent = `${score.toFixed(1).replace(/\.0$/, "")}/100`;
  if (rounded >= 85) scoreBox.classList.add("score-pass");
  else if (rounded >= 65) scoreBox.classList.add("score-mid");
  else if (rounded >= 45) scoreBox.classList.add("score-warn");
  else scoreBox.classList.add("score-fail");

  const cov = scanObj?.scoring_methodology?.coverage_percent;
  const untested = scanObj?.scoring_methodology?.untested_categories || [];
  if (typeof cov === "number" && cov < 100) {
    coverageNote.textContent = `${cov}% tested (${untested.join(", ")} N/T)`;
    coverageNote.classList.remove("hidden");
  }
}

function stopPoll() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function ensurePollWhileScanning(scanning) {
  if (!scanning) {
    stopPoll();
    return;
  }
  if (pollTimer) return;
  pollTimer = setInterval(() => {
    if (!activeTabId) return;
    chrome.runtime.sendMessage({ type: "GET_TAB_STATE", tabId: activeTabId, skipHealth: true }, (res) => {
      if (res?.ok && res.state) {
        renderState(res.state);
      }
    });
  }, 700);
}

function switchTab(tabName) {
  activeTab = tabName;
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  ["overview", "findings", "advisor", "history"].forEach((name) => {
    const panel = document.getElementById(`tab-${name}`);
    if (panel) panel.classList.toggle("hidden", name !== tabName);
  });
  if (tabName === "advisor" && currentState?.scan?.id) {
    void loadCachedAiAnalysis(currentState.scan.id);
  } else if (tabName === "history") {
    void loadHistory();
  }
}

function makeLabeledBlock(labelText, valueText, isMono = false, allowCopy = false, boxClass = "") {
  const wrap = document.createElement("div");
  wrap.className = "detail-block";

  const lblRow = document.createElement("div");
  lblRow.className = "detail-label-row";
  const lbl = document.createElement("span");
  lbl.className = "detail-label";
  lbl.textContent = labelText;
  lblRow.appendChild(lbl);

  if (allowCopy && valueText) {
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn-xs";
    copyBtn.textContent = "Copy";
    copyBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      copyTextWithFeedback(valueText, copyBtn);
    });
    lblRow.appendChild(copyBtn);
  }

  const val = document.createElement("div");
  if (isMono) {
    val.className = `evidence-box ${boxClass}`.trim();
  } else if (boxClass) {
    val.className = boxClass;
  }
  val.textContent = valueText;

  wrap.append(lblRow, val);
  return wrap;
}

function buildFindingCard(f, expandedByDefault = false) {
  const statusKey = statusCssKey(f.status);
  const item = document.createElement("div");
  item.className = `finding-item accent-${statusKey}`;

  const head = document.createElement("div");
  head.className = "finding-head";

  const headLeft = document.createElement("div");
  headLeft.className = "finding-head-left";

  const metaRow = document.createElement("div");
  metaRow.className = "finding-meta-row";

  const modTag = document.createElement("span");
  modTag.className = "mod-tag";
  modTag.textContent = f.module_name;

  const sev = document.createElement("span");
  sev.className = `sev-badge sev-${f.severity}`;
  sev.textContent = f.severity;

  const stBadge = document.createElement("span");
  stBadge.className = `sev-badge ${f.status === "PASS" ? "status-badge-PASS" : "sev-Informational"}`;
  stBadge.textContent = f.status;

  metaRow.append(modTag, sev, stBadge);

  const title = document.createElement("div");
  title.className = "finding-title";
  title.textContent = f.title;

  headLeft.append(metaRow, title);

  const chevron = createChevronSvg(expandedByDefault);
  head.append(headLeft, chevron);

  const body = document.createElement("div");
  body.className = expandedByDefault ? "finding-body" : "finding-body hidden";

  if (f.technical_explanation) {
    body.appendChild(makeLabeledBlock("Technical Analysis", f.technical_explanation));
  }

  const ev = f.evidences?.[0]?.observed_value;
  if (ev) {
    body.appendChild(makeLabeledBlock("Observed Evidence", ev, true, true));
  }

  if (f.expected_config) {
    body.appendChild(makeLabeledBlock("Expected Configuration", f.expected_config, true, false));
  }

  if (f.recommended_remediation) {
    body.appendChild(makeLabeledBlock("Recommended Fix", f.recommended_remediation, false, false, "fix-box"));
  }

  head.addEventListener("click", () => {
    const isNowHidden = body.classList.toggle("hidden");
    chevron.classList.toggle("open", !isNowHidden);
  });

  item.append(head, body);
  return item;
}

function renderFindingsTab(scan) {
  findingsFullList.replaceChildren();
  if (!scan) {
    const m = document.createElement("div");
    m.className = "muted";
    m.textContent = "Run or select a scan to inspect detailed findings.";
    findingsFullList.appendChild(m);
    return;
  }

  const all = scan.findings || [];
  const filtered = all.filter((f) => {
    if (findingsFilter === "actionable") return f.status === "FAIL" || f.status === "WARNING";
    if (findingsFilter === "pass") return f.status === "PASS";
    return true;
  });

  if (filtered.length === 0) {
    const m = document.createElement("div");
    m.className = "muted";
    m.textContent = "No findings match this filter.";
    findingsFullList.appendChild(m);
    return;
  }

  filtered.forEach((f, idx) => {
    findingsFullList.appendChild(buildFindingCard(f, idx === 0 && (f.status === "FAIL" || f.status === "WARNING")));
  });
}

function renderState(state) {
  currentState = state;
  errorBox.classList.add("hidden");
  errorBox.textContent = "";

  if (!state) {
    stopPoll();
    resultHeader.classList.add("hidden");
    emptyOverview.classList.remove("hidden");
    moduleChips.classList.add("hidden");
    overviewActions.classList.add("hidden");
    limitationsBox.classList.add("hidden");
    overviewPreview.replaceChildren();
    renderFindingsTab(null);
    return;
  }

  ensurePollWhileScanning(Boolean(state.scanning));

  if ((state.senderEmail || state.domain) && document.activeElement !== domainInput) {
    domainInput.value = state.domain || state.senderEmail || "";
  }
  if (state.senderEmail || state.domain) {
    detectedContext.textContent = state.senderEmail
      ? `Detected sender: ${state.senderEmail}`
      : `Target domain: ${state.domain}`;
  }

  if (state.error) {
    errorBox.textContent = state.error;
    errorBox.classList.remove("hidden");
  }

  if (!state.scan && !state.scanning) {
    resultHeader.classList.add("hidden");
    emptyOverview.classList.remove("hidden");
    moduleChips.classList.add("hidden");
    overviewActions.classList.add("hidden");
    limitationsBox.classList.add("hidden");
    overviewPreview.replaceChildren();
    auditBtn.disabled = false;
    rescanBtn.disabled = false;
    renderFindingsTab(null);
    return;
  }

  resultHeader.classList.remove("hidden");
  emptyOverview.classList.add("hidden");
  resultDomain.textContent = state.domain || "";
  auditBtn.disabled = Boolean(state.scanning);
  rescanBtn.disabled = Boolean(state.scanning);

  if (state.scanning) {
    resultMeta.textContent = "Running SPF, DKIM, DMARC, TLS & Crypto probes...";
    setScoreBox(null, true, null);
    moduleChips.classList.add("hidden");
    overviewActions.classList.add("hidden");
    limitationsBox.classList.add("hidden");
    overviewPreview.replaceChildren();
    renderFindingsTab(null);
    return;
  }

  const scan = state.scan;
  setScoreBox(scan.overall_score, false, scan);
  resultMeta.textContent = `${scan.risk_level || scan.status}${state.cached ? " • Cached <24h" : " • Fresh Audit"}`;

  moduleChips.replaceChildren();
  moduleChips.classList.remove("hidden");
  const mods = scan.modules_status || {};
  const assessmentsByName = {};
  (scan.assessments || []).forEach((a) => {
    assessmentsByName[a.module_name] = a;
  });

  for (const modName of ["SPF", "DKIM", "DMARC", "TLS", "Cryptographic"]) {
    const st = mods[modName] || "—";
    const rawModScore = assessmentsByName[modName]?.raw_score;
    const cell = document.createElement("div");
    cell.className = "mod-cell";
    const n = document.createElement("div");
    n.className = "mod-name";
    n.textContent = modName === "Cryptographic" ? "Crypto" : modName;
    const s = document.createElement("div");
    s.className = `mod-st st-${statusCssKey(st)}`;
    s.textContent = shortStatusLabel(st);
    const sc = document.createElement("div");
    sc.className = "mod-score";
    sc.textContent = typeof rawModScore === "number" ? `${Math.round(rawModScore)}%` : "—";
    cell.append(n, s, sc);
    moduleChips.appendChild(cell);
  }

  overviewPreview.replaceChildren();
  const actionable = (scan.findings || []).filter((f) => f.status === "FAIL" || f.status === "WARNING");
  if (actionable.length === 0) {
    const okEl = document.createElement("div");
    okEl.className = "finding-item accent-PASS";
    okEl.textContent = "All evaluated security modules passed without actionable findings.";
    overviewPreview.appendChild(okEl);
  } else {
    actionable.slice(0, 5).forEach((f) => {
      overviewPreview.appendChild(buildFindingCard(f, false));
    });
  }

  const cleanLimitations = formatLimitations(scan.limitations);
  if (cleanLimitations) {
    limitationsBox.textContent = `Scope Note: ${cleanLimitations}`;
    limitationsBox.classList.remove("hidden");
  } else {
    limitationsBox.classList.add("hidden");
  }

  overviewActions.classList.remove("hidden");
  renderFindingsTab(scan);

  if (activeTab === "advisor" && scan.id) {
    void loadCachedAiAnalysis(scan.id);
  }
}

function renderAiResult(data) {
  aiContent.replaceChildren();
  if (!data) {
    aiModeBadge.textContent = "Not loaded";
    aiModeBadge.className = "sev-badge sev-Informational";
    const m = document.createElement("div");
    m.className = "muted";
    m.textContent = "Click 'Analyze with AI' to generate evidence-grounded risk prioritization and DNS fixes.";
    aiContent.appendChild(m);
    return;
  }

  aiModeBadge.textContent = data.is_fallback
    ? "Deterministic Rule Engine"
    : `Ollama (${data.model_name})`;
  aiModeBadge.className = data.is_fallback ? "sev-badge sev-Medium" : "sev-badge status-badge-PASS";

  const summary = document.createElement("div");
  summary.className = "ai-summary-box";
  const sumLbl = document.createElement("span");
  sumLbl.className = "detail-label";
  sumLbl.textContent = "Executive Summary";
  const sumText = document.createElement("div");
  sumText.textContent = data.executive_summary;
  summary.append(sumLbl, sumText);
  aiContent.appendChild(summary);

  if (data.historical_comparison) {
    const hist = document.createElement("div");
    hist.className = "notice-box";
    hist.textContent = `Trend: ${data.historical_comparison}`;
    aiContent.appendChild(hist);
  }

  const findingsMap = {};
  (currentState?.scan?.findings || []).forEach((f) => {
    findingsMap[f.id] = f;
  });

  (data.recommendations || []).forEach((rec) => {
    const matchedFinding = findingsMap[rec.finding_id];
    const card = document.createElement("div");
    card.className = `finding-item accent-${rec.risk_priority === "Critical" || rec.risk_priority === "High" ? "FAIL" : rec.risk_priority === "Medium" ? "WARNING" : "NOT_TESTED"}`;

    const topRow = document.createElement("div");
    topRow.className = "row-between";

    const title = document.createElement("div");
    title.className = "finding-title";
    title.textContent = matchedFinding
      ? `#${rec.priority_rank} ${matchedFinding.title}`
      : `#${rec.priority_rank} Priority Remediation`;

    const prio = document.createElement("span");
    prio.className = `sev-badge sev-${rec.risk_priority}`;
    prio.textContent = rec.risk_priority;

    topRow.append(title, prio);
    card.appendChild(topRow);

    if (rec.security_impact) {
      card.appendChild(makeLabeledBlock("Security Impact", rec.security_impact));
    }

    if (rec.recommended_fix) {
      card.appendChild(makeLabeledBlock("Recommended Action", rec.recommended_fix, false, false, "fix-box"));
    }

    if (rec.config_guidance) {
      card.appendChild(makeLabeledBlock("Configuration Guidance", rec.config_guidance, true, true));
    }

    aiContent.appendChild(card);
  });
}

async function loadCachedAiAnalysis(scanId) {
  try {
    const resp = await fetch(`${currentSettings.apiBaseUrl}/api/ai/scans/${encodeURIComponent(scanId)}`);
    if (!resp.ok) {
      renderAiResult(null);
      return;
    }
    const data = await resp.json();
    renderAiResult(data);
  } catch {
    renderAiResult(null);
  }
}

async function triggerAiAnalysis() {
  const scanId = currentState?.scan?.id;
  if (!scanId) return;
  runAiBtn.disabled = true;
  runAiBtn.textContent = "Analyzing...";
  try {
    const resp = await fetch(`${currentSettings.apiBaseUrl}/api/ai/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scan_id: scanId, force_refresh: true }),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    renderAiResult(data);
  } catch (err) {
    aiContent.replaceChildren();
    const errDiv = document.createElement("div");
    errDiv.className = "alert-error";
    errDiv.textContent = `AI analysis failed: ${err?.message || "API error"}`;
    aiContent.appendChild(errDiv);
  } finally {
    runAiBtn.disabled = false;
    runAiBtn.textContent = "Analyze with AI";
  }
}

async function loadHistory() {
  historyList.replaceChildren();
  const loading = document.createElement("div");
  loading.className = "muted";
  loading.textContent = "Loading assessment history...";
  historyList.appendChild(loading);

  try {
    const resp = await fetch(`${currentSettings.apiBaseUrl}/api/history?limit=12`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const payload = await resp.json();
    historyList.replaceChildren();
    const items = payload.items || [];
    if (items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "muted";
      empty.textContent = "No historical scans recorded yet.";
      historyList.appendChild(empty);
      return;
    }

    items.forEach((item) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "history-row";

      const left = document.createElement("div");
      left.className = "min-w-0";
      const d = document.createElement("div");
      d.className = "finding-title";
      d.textContent = item.domain;
      const meta = document.createElement("div");
      meta.className = "muted-small";
      const deltaStr =
        typeof item.score_delta === "number"
          ? ` • ${item.score_delta >= 0 ? "+" : ""}${item.score_delta.toFixed(1)} pts`
          : "";
      meta.textContent = `${new Date(item.started_at).toLocaleString()}${deltaStr}`;
      left.append(d, meta);

      const badge = document.createElement("span");
      const scoreVal = typeof item.overall_score === "number" ? item.overall_score : null;
      badge.className =
        "score-box " +
        (scoreVal === null
          ? "score-mid"
          : scoreVal >= 85
            ? "score-pass"
            : scoreVal >= 65
              ? "score-mid"
              : scoreVal >= 45
                ? "score-warn"
                : "score-fail");
      badge.style.fontSize = "12px";
      badge.style.padding = "4px 8px";
      badge.textContent = scoreVal !== null ? `${scoreVal.toFixed(1).replace(/\.0$/, "")}` : item.status;

      row.append(left, badge);
      row.addEventListener("click", () => void loadScanById(item.scan_id));
      historyList.appendChild(row);
    });
  } catch (err) {
    historyList.replaceChildren();
    const errDiv = document.createElement("div");
    errDiv.className = "alert-error";
    errDiv.textContent = `Could not load history: ${err?.message || "API offline"}`;
    historyList.appendChild(errDiv);
  }
}

async function loadScanById(scanId) {
  try {
    const resp = await fetch(`${currentSettings.apiBaseUrl}/api/scans/${encodeURIComponent(scanId)}`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const scan = await resp.json();
    renderState({
      senderEmail: null,
      domain: scan.domain,
      scanning: false,
      scan,
      cached: true,
      error: scan.status === "FAILED" ? scan.error_message : null,
    });
    switchTab("overview");
  } catch (err) {
    errorBox.textContent = `Failed to load scan: ${err?.message || "API error"}`;
    errorBox.classList.remove("hidden");
  }
}

async function downloadReport(format) {
  const scan = currentState?.scan;
  if (!scan?.id) return;
  const btn = format === "pdf" ? downloadPdfBtn : downloadJsonBtn;
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Downloading...";
  try {
    const resp = await fetch(`${currentSettings.apiBaseUrl}/api/reports/${encodeURIComponent(scan.id)}/${format}`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `securemailscope_${scan.domain}_${scan.id.slice(0, 8)}.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (err) {
    errorBox.textContent = `Report download failed: ${err?.message || "API error"}`;
    errorBox.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

function extractEmailFromActiveDom() {
  const EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;
  const host = location.hostname.toLowerCase();

  function isVisible(el) {
    if (!el || !el.isConnected) return false;
    if (el.closest('[hidden], [aria-hidden="true"]')) return false;
    const st = window.getComputedStyle(el);
    if (st.display === "none" || st.visibility === "hidden" || st.opacity === "0") return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && el.getClientRects().length > 0;
  }

  const mains = Array.from(document.querySelectorAll('[role="main"]'));
  let main = document.body;
  for (let i = mains.length - 1; i >= 0; i -= 1) {
    if (isVisible(mains[i])) {
      main = mains[i];
      break;
    }
  }
  if (!main) return null;

  if (host.includes("mail.google.com")) {
    const selectors = [
      "div[data-message-id] span.gD[email]",
      "div[data-legacy-message-id] span.gD[email]",
      ".adn.ads span.gD[email]",
      "span.gD[email]",
      "h3.iw span[email]",
      "h3 span[email]",
      "div[data-message-id] span[data-hovercard-id*='@']",
      "div[data-legacy-message-id] span[data-hovercard-id*='@']",
      ".adn.ads span[data-hovercard-id*='@']",
      "h3.iw span[data-hovercard-id*='@']",
    ];
    for (const sel of selectors) {
      const nodes = Array.from(main.querySelectorAll(sel));
      for (let i = nodes.length - 1; i >= 0; i -= 1) {
        const n = nodes[i];
        if (!isVisible(n)) continue;
        if (n.closest('[aria-label*="Google Account" i], .g2, tr.zA')) continue;
        const val = n.getAttribute("email") || n.getAttribute("data-hovercard-id") || "";
        const m = val.match(EMAIL_RE);
        if (m) return m[0].toLowerCase();
      }
    }
  } else if (host.includes("outlook.")) {
    const nodes = main.querySelectorAll('[data-testid*="sender" i], [aria-label*="From:" i] [title*="@"], [aria-label*="@"], [title*="@"]');
    for (const n of nodes) {
      if (!isVisible(n)) continue;
      const val = n.getAttribute("title") || n.getAttribute("aria-label") || n.textContent || "";
      const m = val.match(EMAIL_RE);
      if (m) return m[0].toLowerCase();
    }
  }
  return null;
}

async function detectOnActiveTabIfSupported(tab, existingState) {
  const url = String(tab?.url || "");
  if (!/https:\/\/(mail\.google\.com|outlook\.(live|office|office365)\.com)\//i.test(url)) {
    return;
  }
  try {
    await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ["content.js"] }).catch(() => {});
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: extractEmailFromActiveDom,
    });
    const senderEmail = results?.[0]?.result;
    if (!senderEmail) return;

    const liveDomain = senderEmail.split("@").pop();
    const needsScan =
      !existingState ||
      existingState.domain !== liveDomain ||
      existingState.senderEmail !== senderEmail;

    if (needsScan) {
      renderState({ senderEmail, domain: liveDomain, scanning: true });
      chrome.runtime.sendMessage(
        { type: "EMAIL_DETECTED", tabId: tab.id, senderEmail, domain: liveDomain, forceRefresh: false },
        (resp) => {
          if (resp?.ok && resp.state) renderState(resp.state);
        }
      );
    }
  } catch {
    // Ignore restricted frames
  }
}

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  activeTabId = tab?.id || null;

  chrome.runtime.sendMessage({ type: "GET_TAB_STATE", tabId: activeTabId }, (res) => {
    if (chrome.runtime.lastError || !res?.ok) {
      healthPill.textContent = "API Offline";
      healthPill.className = "health-pill offline";
      return;
    }
    currentSettings = res.settings || currentSettings;
    apiUrlInput.value = currentSettings.apiBaseUrl;
    autoScanCheckbox.checked = Boolean(currentSettings.autoScan);

    if (res.health?.database_connected) {
      healthPill.textContent = "API Online";
      healthPill.className = "health-pill online";
    } else {
      healthPill.textContent = "API Offline";
      healthPill.className = "health-pill offline";
    }
    if (res.state) {
      renderState(res.state);
    }
    if (tab) {
      void detectOnActiveTabIfSupported(tab, res.state);
    }
  });
}

chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type === "STATE_UPDATED" && msg.state && (!msg.tabId || !activeTabId || msg.tabId === activeTabId)) {
    renderState(msg.state);
  }
});

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

document.querySelectorAll(".filter-pill").forEach((pill) => {
  pill.addEventListener("click", () => {
    findingsFilter = pill.dataset.filter || "all";
    document.querySelectorAll(".filter-pill").forEach((p) => {
      p.classList.toggle("active", p === pill);
    });
    renderFindingsTab(currentState?.scan || null);
  });
});

settingsBtn.addEventListener("click", () => {
  settingsPanel.classList.toggle("hidden");
});

saveSettingsBtn.addEventListener("click", async () => {
  const rawUrl = apiUrlInput.value.trim();
  if (rawUrl && chrome.permissions?.request) {
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        await chrome.permissions.request({ origins: [`${parsed.origin}/*`] });
      }
    } catch {
      // Ignore invalid URLs or permission request errors; background.js will sanitize
    }
  }
  chrome.runtime.sendMessage(
    {
      type: "SAVE_SETTINGS",
      settings: {
        apiBaseUrl: apiUrlInput.value,
        autoScan: autoScanCheckbox.checked,
      },
    },
    (res) => {
      if (res?.ok) {
        currentSettings = res.settings;
        settingsMsg.textContent = "Saved";
        init();
        setTimeout(() => {
          settingsMsg.textContent = "";
        }, 1500);
      }
    }
  );
});

auditForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const val = domainInput.value.trim();
  if (!val) return;
  const dkimSelectors = parseSelectorsInput();
  renderState({ domain: val, scanning: true });
  switchTab("overview");
  chrome.runtime.sendMessage(
    {
      type: "MANUAL_SCAN",
      tabId: activeTabId,
      input: val,
      dkimSelectors,
      forceRefresh: dkimSelectors.length > 0,
    },
    (res) => {
      if (res?.ok && res.state) renderState(res.state);
      else renderState({ domain: val, scanning: false, error: res?.error || "Failed" });
    }
  );
});

rescanBtn.addEventListener("click", () => {
  const target = currentState?.domain || domainInput.value.trim();
  if (!target) return;
  const dkimSelectors = parseSelectorsInput();
  renderState({ ...currentState, domain: target, scanning: true });
  chrome.runtime.sendMessage(
    { type: "MANUAL_SCAN", tabId: activeTabId, input: target, dkimSelectors, forceRefresh: true },
    (res) => {
      if (res?.ok && res.state) renderState(res.state);
      else renderState({ domain: target, scanning: false, error: res?.error || "Failed" });
    }
  );
});

downloadJsonBtn.addEventListener("click", () => void downloadReport("json"));
downloadPdfBtn.addEventListener("click", () => void downloadReport("pdf"));
runAiBtn.addEventListener("click", () => void triggerAiAnalysis());
refreshHistoryBtn.addEventListener("click", () => void loadHistory());

init();
