const state = {
  data: null,
  lastError: null,
};

function qs(sel) {
  return document.querySelector(sel);
}

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (m) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[m]));
}

function classifyRisk(risk) {
  if (risk >= 60) return "tag-bad";
  if (risk >= 30) return "tag-warn";
  return "tag-ok";
}

function statusTagClass(status) {
  const s = (status || "").toUpperCase();
  if (s.includes("COMPROMISED") || s.includes("CRITICAL")) return "tag-bad";
  if (s.includes("WARN")) return "tag-warn";
  if (s.includes("SECURE") || s.includes("CLEAN")) return "tag-ok";
  return "tag-info";
}

function renderHeader(data) {
  qs("#lastUpdated").textContent = data.timestamp || "unknown";
  qs("#overallRisk").textContent = `${data.risk_level || "UNKNOWN"} (${data.risk_points ?? 0})`;
  qs("#overallRisk").className = classifyRisk(Number(data.risk_points || 0));
}

function renderKpis(data) {
  qs("#kpiSkills").textContent = data.skill_count ?? 0;
  qs("#kpiCritical").textContent = data.last_scan?.critical ?? 0;
  qs("#kpiWarnings").textContent = data.last_scan?.warnings ?? 0;
  qs("#kpiClean").textContent = data.last_scan?.clean ?? 0;
}

function renderGateway(data) {
  const g = data.gateway || {};
  qs("#gatewayRows").innerHTML = `
    <div class="row"><span>Runtime</span><span>${esc(g.version || "unknown")}</span></div>
    <div class="row"><span>Running</span><span class="${g.running ? "tag-ok" : "tag-warn"}">${g.running ? "yes" : "no"}</span></div>
    <div class="row"><span>Bind</span><span>${esc(g.bind || "unknown")}</span></div>
    <div class="row"><span>Auth</span><span class="${(g.auth || "").toLowerCase() === "none" ? "tag-bad" : "tag-ok"}">${esc(g.auth || "unknown")}</span></div>
    <div class="row"><span>Elevated Tools</span><span class="${String(g.elevated) === "true" ? "tag-warn" : "tag-ok"}">${esc(String(g.elevated ?? "unknown"))}</span></div>
  `;
}

function renderEnvironment(data) {
  const env = data.environment || {};
  qs("#envRows").innerHTML = `
    <div class="row"><span>Skills Installed</span><span>${esc(env.skill_count ?? 0)}</span></div>
    <div class="row"><span>Listening Sockets</span><span>${esc(env.listening_count ?? 0)}</span></div>
    <div class="row"><span>Audit Log Size</span><span>${esc(env.audit_log_size || "none")}</span></div>
    <div class="row"><span>Schedule</span><span class="${env.schedule === "not-set" ? "tag-warn" : "tag-ok"}">${esc(env.schedule || "not-set")}</span></div>
  `;
}

function renderChecks(data) {
  const checks = data.last_scan?.checks || [];
  const top = checks.slice(0, 9);
  const html = top.map((c) => {
    const status = c.status || "UNKNOWN";
    return `
      <article class="check">
        <h4>#${esc(c.number)} ${esc(c.name || "Check")}</h4>
        <p class="${statusTagClass(status)}">${esc(status)}</p>
        <p class="mono">${esc(c.detail || "")}</p>
      </article>
    `;
  }).join("");
  qs("#checks").innerHTML = html || '<article class="check"><p class="tag-info">No parsed checks yet. Run scan.sh first.</p></article>';
}

function renderScanMeta(data) {
  const scan = data.last_scan || {};
  qs("#scanRows").innerHTML = `
    <div class="row"><span>Timestamp</span><span>${esc(scan.timestamp || "never")}</span></div>
    <div class="row"><span>Status</span><span class="${statusTagClass(scan.status || "UNKNOWN")}">${esc(scan.status || "UNKNOWN")}</span></div>
    <div class="row"><span>Critical</span><span class="tag-bad">${esc(scan.critical ?? 0)}</span></div>
    <div class="row"><span>Warnings</span><span class="tag-warn">${esc(scan.warnings ?? 0)}</span></div>
    <div class="row"><span>Clean</span><span class="tag-ok">${esc(scan.clean ?? 0)}</span></div>
  `;
}

function renderHistory(data) {
  const history = data.scan_history || [];
  const lines = history.slice(-8).reverse().map((s) => {
    const ts = s.timestamp || "unknown";
    const status = s.status || "UNKNOWN";
    return `${ts} :: ${status} (C:${s.critical || 0} W:${s.warnings || 0} OK:${s.clean || 0})`;
  });
  qs("#history").textContent = lines.length ? lines.join("\n") : "No history yet.";
}

function renderSkills(data) {
  const skills = data.skills || [];
  const rows = skills.slice(0, 10).map((s) => `<div class="row"><span>${esc(s.name || s.dir)}</span><span class="mono">${esc(s.version || "unknown")}</span></div>`).join("");
  qs("#skillsRows").innerHTML = rows || '<div class="row"><span>No skills found</span><span></span></div>';
}

function renderIoc(data) {
  const i = data.ioc || {};
  qs("#iocRows").innerHTML = `
    <div class="row"><span>C2 IPs</span><span>${esc(i.c2_ips || 0)}</span></div>
    <div class="row"><span>Domains</span><span>${esc(i.malicious_domains || 0)}</span></div>
    <div class="row"><span>File Hashes</span><span>${esc(i.file_hashes || 0)}</span></div>
    <div class="row"><span>Publishers</span><span>${esc(i.malicious_publishers || 0)}</span></div>
    <div class="row"><span>Skill Patterns</span><span>${esc(i.malicious_skill_patterns || 0)}</span></div>
    <div class="row"><span>Last Update</span><span class="mono">${esc(i.last_update || "unknown")}</span></div>
  `;
}

function render(data) {
  renderHeader(data);
  renderKpis(data);
  renderGateway(data);
  renderEnvironment(data);
  renderScanMeta(data);
  renderChecks(data);
  renderHistory(data);
  renderSkills(data);
  renderIoc(data);
}

async function refresh() {
  try {
    const res = await fetch("/api/overview", { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    state.data = data;
    state.lastError = null;
    render(data);
  } catch (err) {
    state.lastError = String(err.message || err);
    qs("#history").textContent = `Failed to fetch dashboard data: ${state.lastError}`;
  }
}

window.refreshDashboard = refresh;
refresh();
setInterval(refresh, 15000);
