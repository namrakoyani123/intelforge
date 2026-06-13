const API = "/api";
const SESSION_KEY = "intelforge_session";

let currentInvestigationId = null;
let ollamaOnline = false;
let currentView = "summary";
let lastInvestigationData = null;

const els = {
  form: document.getElementById("investigate-form"),
  targetType: document.getElementById("target-type"),
  targetInput: document.getElementById("target-input"),
  submitBtn: document.getElementById("submit-btn"),
  historyList: document.getElementById("history-list"),
  historyCount: document.getElementById("history-count"),
  resultsMeta: document.getElementById("results-meta"),
  resultsContent: document.getElementById("results-content"),
  reportContent: document.getElementById("report-content"),
  generateReportBtn: document.getElementById("generate-report-btn"),
  exportReportBtn: document.getElementById("export-report-btn"),
  refreshBtn: document.getElementById("refresh-btn"),
  ollamaStatus: document.getElementById("ollama-status"),
  apiStatus: document.getElementById("api-status"),
  scanProgress: document.getElementById("scan-progress"),
  scanProgressSteps: document.getElementById("scan-progress-steps"),
  riskSummary: document.getElementById("risk-summary"),
  viewTabs: document.getElementById("view-tabs"),
  reportEngineBadge: document.getElementById("report-engine-badge"),
};

function getSessionId() {
  let id = localStorage.getItem(SESSION_KEY);
  if (!id) {
    id = crypto.randomUUID();
    localStorage.setItem(SESSION_KEY, id);
  }
  return id;
}

function apiHeaders(extra = {}) {
  return {
    "Content-Type": "application/json",
    "X-IntelForge-Session": getSessionId(),
    ...extra,
  };
}

async function fetchJSON(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: apiHeaders(options.headers),
  });
  if (!response.ok) {
    const err = await response.json().catch(() => ({ detail: response.statusText }));
    const detail = Array.isArray(err.detail)
      ? err.detail.map((d) => d.msg || d).join(", ")
      : err.detail || "Request failed";
    throw new Error(detail);
  }
  return response.json();
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatDate(iso) {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function renderMarkdown(text) {
  return text
    .replace(/^## (.+)$/gm, "<h2>$1</h2>")
    .replace(/^### (.+)$/gm, "<h3>$1</h3>")
    .replace(/^\* (.+)$/gm, "<li>$1</li>")
    .replace(/^- (.+)$/gm, "<li>$1</li>")
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/\n\n/g, "</p><p>")
    .replace(/^(?!<[hpuo]|<li)(.+)$/gm, "<p>$1</p>")
    .replace(/(<li>.*<\/li>)/gs, (match) => `<ul>${match}</ul>`)
    .replace(/<\/ul>\s*<ul>/g, "");
}

function riskClass(level) {
  const map = { Low: "risk-low", Medium: "risk-medium", High: "risk-high" };
  return map[level] || "risk-low";
}

const SCAN_PROGRESS = {
  web_scan: [
    { step: "step1", label: "Subdomain Enum" },
    { step: "step2", label: "API Discovery" },
    { step: "step3", label: "Credential Scan" },
    { step: "done", label: "Complete" },
  ],
  domain: [
    { step: "step1", label: "DNS, WHOIS & SSL" },
    { step: "step2", label: "Subdomain Enum" },
    { step: "step3", label: "API & Credential Scan" },
    { step: "done", label: "Complete" },
  ],
  email: [
    { step: "step1", label: "Email & Security Records" },
    { step: "step2", label: "Domain Subdomain Enum" },
    { step: "step3", label: "Exposure Scan" },
    { step: "done", label: "Complete" },
  ],
  username: [
    { step: "step1", label: "Platform Sweep" },
    { step: "step2", label: "GET Verification" },
    { step: "step3", label: "GitHub Deep Dive" },
    { step: "done", label: "Complete" },
  ],
  location: [
    { step: "step1", label: "Multi-source Geocoding" },
    { step: "step2", label: "Reverse Lookup" },
    { step: "step3", label: "Nearby Context" },
    { step: "done", label: "Complete" },
  ],
};

function renderProgressSteps(targetType) {
  if (!els.scanProgressSteps) return;
  const steps = SCAN_PROGRESS[targetType] || SCAN_PROGRESS.web_scan;
  els.scanProgressSteps.innerHTML = steps
    .map(
      (entry, index) =>
        `<div class="progress-step${index === 0 ? " active" : ""}" data-step="${entry.step}">${escapeHtml(entry.label)}</div>`
    )
    .join("");
}

function setScanProgress(activeStep) {
  if (!els.scanProgress) return;
  els.scanProgress.classList.remove("hidden");
  els.scanProgress.querySelectorAll(".progress-step").forEach((step) => {
    step.classList.toggle("active", step.dataset.step === activeStep);
    step.classList.toggle("done", getStepOrder(step.dataset.step) < getStepOrder(activeStep));
  });
}

function getStepOrder(step) {
  return { step1: 0, step2: 1, step3: 2, done: 3 }[step] ?? 0;
}

function hideScanProgress() {
  els.scanProgress?.classList.add("hidden");
}

function animateScanProgress(targetType) {
  const steps = SCAN_PROGRESS[targetType];
  if (!steps) return null;
  renderProgressSteps(targetType);
  setScanProgress("step1");
  const timers = [
    setTimeout(() => setScanProgress("step2"), 60000),
    setTimeout(() => setScanProgress("step3"), 120000),
  ];
  return () => {
    timers.forEach(clearTimeout);
    setScanProgress("done");
    setTimeout(hideScanProgress, 1200);
  };
}

function renderRiskSummary(data) {
  if (!data.risk_summary) {
    els.riskSummary.classList.add("hidden");
    return;
  }
  const rs = data.risk_summary;
  const stats = rs.stats || {};
  els.riskSummary.classList.remove("hidden");
  els.riskSummary.innerHTML = `
    <div class="risk-card ${riskClass(rs.level)}">
      <div class="risk-level">${escapeHtml(rs.level)} Risk</div>
      <div class="risk-stats">
        ${stats.subdomains != null ? `<span>${stats.subdomains} subdomains</span>` : ""}
        ${stats.live_hosts != null ? `<span>${stats.live_hosts} live</span>` : ""}
        ${stats.api_endpoints != null ? `<span>${stats.api_endpoints} APIs</span>` : ""}
        ${stats.api_hosts_scanned != null ? `<span>${stats.api_hosts_scanned} hosts scanned</span>` : ""}
        ${stats.credential_findings != null ? `<span>${stats.credential_findings} cred hits</span>` : ""}
        ${stats.ssl_grade ? `<span>SSL ${stats.ssl_grade}</span>` : ""}
        ${data.scan_duration_seconds ? `<span>${data.scan_duration_seconds}s scan</span>` : ""}
      </div>
      ${rs.signals?.length ? `<ul class="risk-signals">${rs.signals.map((s) => `<li>${escapeHtml(s)}</li>`).join("")}</ul>` : ""}
    </div>`;
}

function renderTable(headers, rows) {
  if (!rows.length) return '<p class="empty">No data.</p>';
  return `<div class="table-wrap"><table class="data-table">
    <thead><tr>${headers.map((h) => `<th>${h}</th>`).join("")}</tr></thead>
    <tbody>${rows.map((row) => `<tr>${row.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody>
  </table></div>`;
}

function renderCollectorSummary(result) {
  const d = result.data || {};
  if (result.collector === "subdomain_enum") {
    const rows = (d.subdomains || []).slice(0, 20).map((s) => [
      escapeHtml(s.subdomain),
      escapeHtml(s.source || "—"),
      escapeHtml(s.record || "—"),
    ]);
    return `<h4>Subdomains (${d.total_found || 0} found, ${d.live_count || 0} live)</h4>${renderTable(["Subdomain", "Source", "Record"], rows)}`;
  }
  if (result.collector === "api_discovery") {
    const rows = (d.endpoints || []).slice(0, 25).map((e) => [
      escapeHtml(e.host || "—"),
      `<code>${escapeHtml(e.url || "")}</code>`,
      escapeHtml(String(e.status ?? e.method ?? "—")),
      escapeHtml(e.source || "—"),
      e.protected ? '<span class="tag failed">protected</span>' : "",
    ]);
    return `<h4>API Endpoints (${d.endpoints_found || 0} on ${d.hosts_scanned_count || 0} hosts)</h4>
      <p class="hint">Hosts: ${escapeHtml((d.hosts_scanned || []).join(", "))}</p>
      ${renderTable(["Host", "URL", "Status", "Source", ""], rows)}`;
  }
  if (result.collector === "credential_scan") {
    const rows = (d.findings || []).map((f) => [
      escapeHtml(f.type),
      `<code>${escapeHtml(f.source || "")}</code>`,
      escapeHtml(f.masked_value || ""),
    ]);
    return `<h4>Credential Scan (${d.findings_count || 0} findings, ${d.files_scanned || 0} files)</h4>${renderTable(["Type", "Source", "Masked"], rows)}`;
  }
  if (result.collector === "domain_intel") {
    return `<h4>Domain Intel</h4>
      <p>SSL Grade: <strong>${escapeHtml(d.ssl?.grade || "—")}</strong> · MX: ${d.has_mx ? "Yes" : "No"} · IPs: ${escapeHtml((d.resolved_ips || []).join(", "))}</p>`;
  }
  if (result.collector === "ip_intel") {
    const rows = (d.records || []).map((r) => [
      escapeHtml(r.ip || ""),
      escapeHtml(r.country || "—"),
      escapeHtml(r.org || r.isp || "—"),
      escapeHtml(r.asn || "—"),
    ]);
    return `<h4>IP / ASN Intelligence</h4>${renderTable(["IP", "Country", "Org", "ASN"], rows)}`;
  }
  if (result.collector === "breach_check") {
    const breaches = d.breaches || [];
    if (!d.checked) return `<h4>Breach Check</h4><p class="hint">${escapeHtml(d.note || "Not configured")}</p>`;
    const rows = breaches.map((b) => [escapeHtml(b.name), escapeHtml(b.breach_date || ""), escapeHtml(String(b.pwn_count || ""))]);
    return `<h4>Breach Check (${d.breach_count || 0})</h4>${rows.length ? renderTable(["Breach", "Date", "Records"], rows) : "<p>No breaches found.</p>"}`;
  }
  if (result.collector === "username_footprint") {
    const github = d.github_deep || {};
    const repoCount = github.repos?.count ?? 0;
    return `<h4>Username Footprint</h4>
      <p>Found on ${d.platforms_found || 0}/${d.platforms_checked || 0}: ${escapeHtml((d.found_on || []).join(", "))}</p>
      <p class="hint">GET verified: ${d.get_verified_count || 0} · GitHub repos sampled: ${repoCount}</p>`;
  }
  if (result.collector === "email_intel") {
    const sec = d.email_security || {};
    return `<h4>Email Intel</h4>
      <p><strong>${escapeHtml(d.email || "")}</strong> · MX: ${d.has_mx ? "Yes" : "No"} · Disposable: ${d.is_disposable ? "Yes" : "No"}</p>
      <p>SPF: ${sec.has_spf ? "Yes" : "No"} · DMARC: ${sec.has_dmarc ? "Yes" : "No"}</p>`;
  }
  if (result.collector === "geo_intel") {
    const primary = d.primary || {};
    const coords = d.coordinates || {};
    return `<h4>Geo Intel</h4>
      <p><strong>${escapeHtml(primary.display_name || d.query || "—")}</strong></p>
      <p>Matches: ${d.match_count || 0} · Sources: ${escapeHtml((d.sources_used || []).join(", "))}</p>
      <p>Coordinates: ${escapeHtml(String(coords.lat || "—"))}, ${escapeHtml(String(coords.lon || "—"))}</p>
      ${d.timezone?.time_zone ? `<p>Timezone: ${escapeHtml(d.timezone.time_zone)}</p>` : ""}`;
  }
  return `<pre class="collector-body">${escapeHtml(JSON.stringify(d, null, 2))}</pre>`;
}

function renderResultsContent(data) {
  if (!data.results?.length) {
    els.resultsContent.innerHTML = '<p class="empty">No collector results.</p>';
    return;
  }

  if (currentView === "raw") {
    els.resultsContent.innerHTML = data.results
      .map(
        (r) => `<div class="collector-card"><div class="collector-header"><h3>${escapeHtml(r.collector)}</h3></div>
        <div class="collector-body">${escapeHtml(JSON.stringify(r, null, 2))}</div></div>`
      )
      .join("");
    return;
  }

  if (currentView === "summary") {
    els.resultsContent.innerHTML = data.results
      .map(
        (r) => `<div class="collector-card"><div class="collector-header">
          <h3>${escapeHtml(r.collector)}</h3>
          <span class="status-pill ${r.status}">${r.status}</span>
          ${r.data?.duration_seconds ? `<span class="tag">${r.data.duration_seconds}s</span>` : ""}
        </div><div class="collector-body summary-view">${renderCollectorSummary(r)}</div></div>`
      )
      .join("");
    return;
  }

  els.resultsContent.innerHTML = data.results
    .map((r) => {
      const body = r.error ? r.error : JSON.stringify(r.data, null, 2);
      return `<div class="collector-card"><div class="collector-header"><h3>${escapeHtml(r.collector)}</h3>
        <span class="status-pill ${r.status}">${r.status}</span></div>
        <div class="collector-body">${escapeHtml(body)}</div></div>`;
    })
    .join("");
}

function renderInvestigation(data) {
  lastInvestigationData = data;
  currentInvestigationId = data.id;

  els.resultsMeta.classList.remove("hidden");
  els.viewTabs.classList.remove("hidden");
  els.resultsMeta.innerHTML = `
    <span><strong>ID:</strong> #${data.id}</span>
    <span><strong>Target:</strong> ${escapeHtml(data.target)}</span>
    <span><strong>Type:</strong> ${data.target_type}</span>
    <span><strong>Status:</strong> ${data.status}</span>`;

  renderRiskSummary(data);
  renderResultsContent(data);

  els.generateReportBtn.classList.remove("hidden");
  els.generateReportBtn.disabled = data.status !== "completed";

  if (data.ai_report) {
    els.exportReportBtn.classList.remove("hidden");
    els.reportContent.innerHTML = renderMarkdown(data.ai_report);
    if (data.report_engine) {
      els.reportEngineBadge.classList.remove("hidden");
      els.reportEngineBadge.textContent = data.report_engine === "ollama" ? "Ollama AI" : "Local Engine";
      els.reportEngineBadge.className = `badge ${data.report_engine === "ollama" ? "badge-ok" : "badge-warn"}`;
    }
  } else {
    els.exportReportBtn.classList.add("hidden");
    els.reportEngineBadge.classList.add("hidden");
    els.reportContent.innerHTML = '<p class="empty">No report yet. Click generate — uses Ollama when available.</p>';
  }
}

function renderHistory(payload) {
  const items = payload.items || payload;
  const total = payload.total ?? items.length;

  if (els.historyCount) {
    els.historyCount.textContent = total ? `(${total})` : "";
  }

  if (!items.length) {
    els.historyList.innerHTML = '<p class="empty">No investigations yet. Be the first to scan!</p>';
    return;
  }
  els.historyList.innerHTML = items
    .map(
      (item) => `<div class="history-item ${item.id === currentInvestigationId ? "active" : ""}" data-id="${item.id}">
        <div class="target">${escapeHtml(item.target)}</div>
        <div class="meta">
          <span class="tag">${item.target_type}</span>
          <span class="tag ${item.status}">${item.status}</span>
          ${item.has_ai_report ? '<span class="tag completed">Report</span>' : ""}
          <span>${formatDate(item.created_at)}</span>
        </div></div>`
    )
    .join("");
  els.historyList.querySelectorAll(".history-item").forEach((node) => {
    node.addEventListener("click", () => loadInvestigation(Number(node.dataset.id)));
  });
}

function setLoading(loading) {
  els.submitBtn.disabled = loading;
  els.submitBtn.querySelector(".btn-text").classList.toggle("hidden", loading);
  els.submitBtn.querySelector(".btn-loader").classList.toggle("hidden", !loading);
}

async function checkHealth() {
  try {
    const health = await fetchJSON(`${API}/health`);
    els.apiStatus.textContent = "API Online";
    els.apiStatus.className = "badge badge-ok";
    if (health.ollama_available) {
      ollamaOnline = true;
      const models = health.ollama_models.slice(0, 2).join(", ") || "ready";
      els.ollamaStatus.textContent = `Ollama Online (${models})`;
      els.ollamaStatus.className = "badge badge-ok";
      els.generateReportBtn.textContent = "Generate AI Report (Ollama)";
    } else {
      ollamaOnline = false;
      els.ollamaStatus.textContent = "Ollama Offline — Local Engine";
      els.ollamaStatus.className = "badge badge-warn";
      els.generateReportBtn.textContent = "Generate Report (Local Engine)";
    }
  } catch {
    els.apiStatus.textContent = "API Offline";
    els.apiStatus.className = "badge badge-off";
  }
}

async function loadHistory() {
  renderHistory(await fetchJSON(`${API}/investigations?limit=100`));
}

function getSharedInvestigationId() {
  const params = new URLSearchParams(window.location.search);
  const fromQuery = params.get("investigation") || params.get("id");
  if (fromQuery) return Number(fromQuery);
  const hash = window.location.hash.replace(/^#\/?/, "");
  if (/^\d+$/.test(hash)) return Number(hash);
  if (hash.startsWith("investigation/")) return Number(hash.split("/")[1]);
  return null;
}

function setSharedInvestigationId(id) {
  const url = new URL(window.location.href);
  url.searchParams.set("investigation", String(id));
  url.hash = "";
  window.history.replaceState({}, "", url);
}

async function initFromUrl() {
  const sharedId = getSharedInvestigationId();
  if (sharedId) {
    try {
      await loadInvestigation(sharedId);
      return;
    } catch {
      // fall through to history load
    }
  }
  await loadHistory();
}

async function loadInvestigation(id) {
  renderInvestigation(await fetchJSON(`${API}/investigations/${id}`));
  setSharedInvestigationId(id);
  await loadHistory();
}

els.form.addEventListener("submit", async (event) => {
  event.preventDefault();
  setLoading(true);
  const targetType = els.targetType.value;
  const finishProgress = animateScanProgress(targetType);

  try {
    const data = await fetchJSON(`${API}/investigate`, {
      method: "POST",
      body: JSON.stringify({
        target: els.targetInput.value.trim(),
        target_type: els.targetType.value,
      }),
    });
    finishProgress?.();
    renderInvestigation(data);
    setSharedInvestigationId(data.id);
    await loadHistory();
  } catch (error) {
    hideScanProgress();
    alert(`Investigation failed: ${error.message}`);
  } finally {
    setLoading(false);
  }
});

els.generateReportBtn.addEventListener("click", async () => {
  if (!currentInvestigationId) return;
  els.generateReportBtn.disabled = true;
  els.reportContent.innerHTML = ollamaOnline
    ? '<p class="empty">Ollama analyzing…</p>'
    : '<p class="empty">Local engine building report…</p>';
  try {
    renderInvestigation(
      await fetchJSON(`${API}/investigations/${currentInvestigationId}/report`, {
        method: "POST",
        body: JSON.stringify({}),
      })
    );
    await loadHistory();
  } catch (error) {
    els.reportContent.innerHTML = `<p class="empty" style="color:var(--danger)">${escapeHtml(error.message)}</p>`;
  } finally {
    els.generateReportBtn.disabled = false;
    await checkHealth();
  }
});

els.exportReportBtn.addEventListener("click", async () => {
  if (!currentInvestigationId) return;
  try {
    const response = await fetch(
      `${API}/investigations/${currentInvestigationId}/report/export`,
      { headers: apiHeaders() }
    );
    if (!response.ok) throw new Error("Export failed");
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `intelforge-report-${currentInvestigationId}.md`;
    a.click();
    URL.revokeObjectURL(url);
  } catch (error) {
    alert(`Export failed: ${error.message}`);
  }
});

els.viewTabs?.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    els.viewTabs.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    currentView = tab.dataset.view;
    if (lastInvestigationData) renderResultsContent(lastInvestigationData);
  });
});

els.refreshBtn.addEventListener("click", loadHistory);
document.querySelectorAll(".chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    els.targetType.value = chip.dataset.type;
    els.targetInput.value = chip.dataset.target;
  });
});

checkHealth();
initFromUrl();
setInterval(checkHealth, 30000);
