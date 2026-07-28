"use strict";

const TABS = [
  { label: "ALL",       source: "" },
  { label: "FILES",     source: "files" },
  { label: "DOWNLOADS", source: "downloads" },
  { label: "NETWORK",   source: "network" },
  { label: "UPLOADS",   source: "correlate" },
  { label: "ANALYSIS",  source: "analysis" },
  { label: "SECURITY",  source: "persistence,devices,procs" },
  { label: "SYSMON",    source: "sysmon" },
  { label: "INCIDENTS", view: "incidents" },
  { label: "ASSISTANT", view: "assistant" },
  { label: "AI",        view: "ai" },
  { label: "SETTINGS",  view: "settings" },
];

const VIEWS = ["events", "incidents", "assistant", "ai", "settings"];
const BAND_CLASS = { LOW: "b-low", MEDIUM: "b-med", HIGH: "b-high", CRITICAL: "b-crit" };

const SEV_RANK = { low: 0, medium: 1, high: 2 };

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"]/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

let active = 0;

// Rows with nothing in path/url (volume spikes, settings changes) carry their meaning in
// detail, which is a plain string for those. JSON details are left to the hover title.
const plain = (detail) =>
  !detail || detail.startsWith("{") || detail.startsWith("[") ? "" : detail;

const fmtBytes = (n) => {
  if (n === null || n === undefined || n === "") return "";
  let v = Number(n), u = ["B", "K", "M", "G", "T"], i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i ? v.toFixed(1) : v) + u[i];
};

const fmtTime = (iso) => {
  const d = new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z");
  return d.toLocaleString([], { month: "short", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit" });
};

const PAGE_SIZE = 50;
let page = 0;

// Filters only. Export uses these alone so "EXPORT CSV" gives the whole filtered set,
// not just the 50 rows currently on screen.
const filterParams = () => {
  const p = new URLSearchParams();
  if (TABS[active].source) p.set("source", TABS[active].source);
  if ($("q").value.trim()) p.set("q", $("q").value.trim());
  if ($("sev").value) p.set("severity", $("sev").value);
  return p;
};

const pageParams = () => {
  const p = filterParams();
  p.set("offset", String(page * PAGE_SIZE));
  // One extra row is the cheapest way to know whether a next page exists -- no COUNT(*)
  // over the whole table on every 2-second poll.
  p.set("limit", String(PAGE_SIZE + 1));
  return p;
};

function goToPage(n) {
  page = Math.max(0, n);
  refresh();
}

// ---------- tabs / views ----------

function renderTabs() {
  $("tabs").innerHTML = "";
  TABS.forEach((t, i) => {
    const b = document.createElement("button");
    b.textContent = t.label;
    if (i === active) b.className = "active";
    b.onclick = () => {
      active = i;
      page = 0;                       // a new tab is a new result set
      renderTabs();
      showView(TABS[active].view || "events");
    };
    $("tabs").appendChild(b);
  });
}

function showView(name) {
  for (const view of VIEWS) $(view + "-view").hidden = view !== name;
  if (name === "settings") loadSettings();
  else if (name === "ai") loadAI();
  else if (name === "incidents") loadIncidents();
  else if (name === "assistant") loadAssistant();
  else refresh();
}

const currentView = () => TABS[active].view || "events";

// ---------- events view ----------

function renderBars(hourly, elementId = "bars") {
  const el = $(elementId);
  if (!el) return;
  const counts = new Map(hourly.map((h) => [h.h, h.c]));
  const now = new Date();
  const cells = [];
  for (let i = 23; i >= 0; i--) {
    const d = new Date(now.getTime() - i * 3600e3);
    cells.push([counts.get(d.toISOString().slice(0, 13)) || 0, d]);
  }
  const max = Math.max(1, ...cells.map((c) => c[0]));
  el.innerHTML = cells.map(([c, d]) =>
    `<div style="height:${Math.max(2, (c / max) * 100)}%" ` +
    `data-t="${d.getHours()}:00 · ${c} events"></div>`).join("");
}

function renderBandChart(byBand) {
  const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const total = order.reduce((a, b) => a + (byBand[b] || 0), 0);
  $("ai-bands").innerHTML = total
    ? order.map((b) => `<div class="bandrow">
        <span class="lbl">${b}</span>
        <div class="riskbar ${BAND_CLASS[b]}">
          <div style="width:${pct(100 * (byBand[b] || 0) / total)}"></div>
          <span>${byBand[b] || 0}</span>
        </div></div>`).join("")
    : '<p class="hint">no incidents scored yet</p>';
}

function renderList(el, items, empty) {
  el.innerHTML = items.length
    ? items.map(([a, b]) => `<li><span>${a}</span><span>${b}</span></li>`).join("")
    : `<li class="empty">${empty}</li>`;
}

function renderPager(shown, hasNext) {
  $("prev").disabled = page === 0;
  $("next").disabled = !hasNext;
  const first = page * PAGE_SIZE;
  $("pageinfo").textContent = shown
    ? `rows ${first + 1}-${first + shown} · page ${page + 1}`
    : `page ${page + 1} · empty`;
  $("livenote").textContent = page > 0
    ? "live updates paused while paging" : "";
}

function renderRows(rows) {
  const body = $("events").tBodies[0];
  if (!rows.length) {
    body.innerHTML = `<tr><td colspan="7" class="hint">no events match</td></tr>`;
    $("rowcount").textContent = "";
    return;
  }
  body.innerHTML = rows.map((r) => {
    const inferred = r.confidence === "inferred";
    const dest = [r.dest_host || r.dest_ip || "", r.dest_port ? ":" + r.dest_port : ""].join("");
    return `<tr class="${inferred ? "inferred" : ""}" title="${esc(r.detail || "")}">
      <td class="time">${fmtTime(r.ts_utc)}</td>
      <td><span class="tag">${esc(r.source)}/${esc(r.kind)}</span>${
        inferred ? '<span class="guess">inferred</span>' : ""}</td>
      <td><span class="tag sev-${esc(r.severity)}">${esc(r.severity)}</span></td>
      <td>${esc(r.process_name || "")}</td>
      <td class="path">${esc(r.url || r.path || plain(r.detail))}</td>
      <td class="dest">${esc(dest)}</td>
      <td class="num">${fmtBytes(r.bytes)}</td>
    </tr>`;
  }).join("");
  $("rowcount").textContent = `${rows.length} rows`;
}

async function refresh(opts = {}) {
  const onSettings = currentView() !== "events";
  // Past page 1 the timer must not re-fetch rows: new events shift every offset, so the
  // table would reshuffle under you mid-read. Paging or filtering still refreshes.
  const frozen = opts.fromTimer && page > 0;
  const wantRows = !onSettings && !frozen;
  try {
    // On the settings tab only the header pills need updating; skip the heavy queries.
    const [rows, stats, state] = await Promise.all([
      wantRows ? fetch("/api/events?" + pageParams()).then((r) => r.json()) : null,
      onSettings ? null : fetch("/api/stats").then((r) => r.json()),
      fetch("/api/state").then((r) => r.json()),
    ]);

    if (!onSettings) {
      if (rows) {
        const hasNext = rows.length > PAGE_SIZE;
        const visible = rows.slice(0, PAGE_SIZE);
        renderRows(visible);
        renderPager(visible.length, hasNext);
      }
      renderBars(stats.hourly);
      const bySev = Object.fromEntries(stats.by_severity.map((s) => [s.severity, s.c]));
      $("c-total").textContent = stats.total;
      $("c-24h").textContent = stats.by_severity.reduce((a, s) => a + s.c, 0);
      $("c-med").textContent = bySev.medium || 0;
      $("c-high").textContent = bySev.high || 0;
      renderList($("alerts"),
        stats.alerts.map((a) => [`${esc(a.source)}/${esc(a.kind)} · ${esc(a.path || a.process_name || "")}`,
                                 fmtTime(a.ts_utc)]),
        "nothing flagged");
      renderList($("dests"), stats.top_dests.map((d) => [esc(d.host), d.c + "×"]),
        "no outbound traffic recorded");
      $("foot").textContent =
        `watching ${state.watch_dirs.length} folders · collectors: ` +
        `${state.collectors.join(" ")} · csv archive: ${state.history_dir}`;
      $("export").href = "/api/export.csv?" + filterParams();
    }

    const h = Math.floor(state.uptime_sec / 3600), m = Math.floor(state.uptime_sec % 3600 / 60);
    $("p-uptime").textContent = `uptime ${h}h ${m}m`;
    const sm = $("p-sysmon");
    sm.textContent = "sysmon " + (state.sysmon.enabled ? "ON" : "OFF");
    sm.className = "pill " + (state.sysmon.enabled ? "on" : "off");
    sm.title = state.sysmon.reason || "";
    $("p-net").textContent = `net ↑${fmtBytes(state.net.sent)} ↓${fmtBytes(state.net.recv)}`;
    const pb = $("p-pause");
    pb.textContent = state.paused ? "PAUSED" : "PAUSE";
    pb.className = "pill btn" + (state.paused ? " paused" : "");
  } catch (e) {
    if (!onSettings) {
      $("foot").textContent = "lost connection to Matrix (is the tray app still running?)";
    }
  }
}

// ---------- AI view ----------

const pct = (n) => `${Math.max(0, Math.min(100, Math.round(n)))}%`;

function riskBar(score, band) {
  return `<div class="riskbar ${BAND_CLASS[band] || "b-low"}">
    <div style="width:${pct(score)}"></div><span>${score}</span></div>`;
}

function metricsTable(model) {
  // A model with no metrics has never been evaluated. Saying so is the whole point:
  // an empty cell here must never be mistaken for a good score.
  if (!model.metrics || !Object.keys(model.metrics).length) {
    return `<p class="hint">Not evaluated — no metrics exist for this model. Run its
      <code>evaluate</code> step; until then nothing is displayed here because nothing
      was measured.</p>`;
  }
  const pretty = { roc_auc: "ROC-AUC", pr_auc: "PR-AUC", f1: "F1", accuracy: "accuracy",
    precision: "precision", recall: "recall", operating_threshold: "threshold",
    test_rows: "test rows", train_windows: "train windows",
    holdout_windows: "holdout windows", flag_rate_holdout: "flag rate",
    alerts_per_day: "alerts/day", probe_detection_rate: "probe detection",
    threshold: "threshold", evaluated_utc: "evaluated" };
  return `<table class="mini">${Object.entries(model.metrics).map(([k, v]) =>
    `<tr><td>${esc(pretty[k] || k)}</td><td class="num">${
      k === "evaluated_utc" ? fmtTime(String(v)) : esc(String(v))}</td></tr>`).join("")}</table>`;
}

async function loadAI() {
  let ml, preds, stats;
  try {
    [ml, preds, stats] = await Promise.all([
      fetch("/api/ml/status").then((r) => r.json()),
      fetch("/api/ml/predictions?limit=60").then((r) => r.json()),
      fetch("/api/stats").then((r) => r.json()),
    ]);
  } catch (e) {
    $("ai-models").innerHTML = '<p class="hint bad-text">lost connection to Matrix</p>';
    return;
  }

  const counts = ml.counts || {};
  const inc = ml.incidents || {};
  const on = ml.enabled && ml.any_available;
  $("ai-state").innerHTML = on
    ? `<span class="ok">● ${ml.shadow_mode ? "SHADOW" : "ACTIVE"}</span>`
    : `<span class="bad-text">● ${ml.enabled ? "NO MODELS" : "OFF"}</span>`;
  $("ai-state-note").textContent = ml.shadow_mode
    ? "recording predictions without changing severity" : "models can raise severity";
  $("ai-files").textContent = counts.files_analyzed ?? 0;
  $("ai-malicious").textContent = counts.malicious ?? 0;
  $("ai-anomalies").textContent = counts.anomalies ?? 0;
  $("ai-incidents").textContent = inc.high_risk ?? 0;

  // Model status
  $("ai-models").innerHTML = ml.models.map((m) => {
    const dot = m.available ? '<span class="ok">●</span>' : '<span class="off">●</span>';
    return `<div class="model">
      <div class="model-head">
        <span class="model-name">${dot} ${esc(m.name)}</span>
        <span class="tag ${m.available ? "sev-low" : ""}">${esc(m.status || "—")}</span>
      </div>
      <div class="kv">
        <span>version</span><span>${esc(m.version || "—")}</span>
        <span>dataset</span><span>${esc(m.dataset || "—")}</span>
        <span>trained</span><span>${m.trained_utc ? fmtTime(m.trained_utc) : "—"}</span>
        <span>samples</span><span>${(m.train_samples || 0).toLocaleString()}</span>
      </div>
      ${m.available ? "" : `<p class="hint bad-text">unavailable: ${esc(m.reason || "")}</p>`}
      ${metricsTable(m)}
    </div>`;
  }).join("");

  // Worker health — the subprocess that actually runs inference
  const w = ml.worker || {}, ps = ml.pescan || {};
  $("ai-worker").innerHTML = `<div class="kv">
    <span>inference worker</span><span>${w.available ? '<span class="ok">running</span>'
      : '<span class="off">not started</span>'}</span>
    <span>.venv-ml</span><span>${w.venv_present ? "present" : '<span class="bad-text">missing</span>'}</span>
    <span>PE scans</span><span>${(ps.stats || {}).scanned ?? 0} scanned,
      ${(ps.stats || {}).cached ?? 0} cached, ${(ps.stats || {}).errors ?? 0} errors</span>
    <span>queued</span><span>${ps.queued ?? 0}</span>
  </div>${w.error ? `<p class="hint bad-text">${esc(w.error)}</p>` : ""}`;

  // Charts belonging to THIS view. renderBars defaults to the events view's element,
  // which is hidden from here -- pass the AI view's own container.
  renderBars(stats.hourly, "ai-bars");
  renderBandChart(inc.by_band || {});

  // Recent findings
  $("ai-findings").innerHTML = preds.length ? preds.map((p) => {
    let reasons = {};
    try { reasons = JSON.parse(p.reasons || "{}"); } catch (e) { reasons = {}; }
    const top = (reasons.top_features || []).map((f) => f.feature).slice(0, 2).join(", ");
    const isFile = p.target === "file";
    const sev = p.classification === "likely_malicious" ? "sev-high"
      : (p.classification === "anomalous" || p.classification === "suspicious")
        ? "sev-medium" : "sev-low";
    return `<tr>
      <td class="time">${fmtTime(p.ts_utc)}</td>
      <td class="path">${esc(isFile ? p.target_key.slice(0, 16) + "…" : p.target_key)}</td>
      <td><span class="tag">${esc(p.model_name)}</span></td>
      <td class="num">${p.score === null ? "" : Number(p.score).toFixed(6)}</td>
      <td><span class="tag ${sev}">${esc(p.classification || "")}</span></td>
      <td class="path">${esc(top || (reasons.threshold !== undefined
        ? `threshold ${reasons.threshold}` : ""))}</td>
    </tr>`;
  }).join("") : `<tr><td colspan="6" class="hint">no predictions yet — the models run when
    an executable appears or a 5-minute window closes</td></tr>`;
}

// ---------- incidents view ----------

let openIncident = null;

async function loadIncidents() {
  let data;
  try {
    data = await fetch("/api/incidents?limit=50").then((r) => r.json());
  } catch (e) {
    $("inc-list").innerHTML = '<p class="hint bad-text">lost connection</p>';
    return;
  }
  const stats = data.stats || {};
  $("inc-summary").textContent =
    `${stats.total ?? 0} incidents · ${stats.open ?? 0} open · ${stats.high_risk ?? 0} high risk`;

  if (!data.incidents.length) {
    $("inc-list").innerHTML = `<p class="hint">No incidents. Related events get grouped
      here when something notable happens — a suspicious process, a startup entry, a
      flagged executable, a first-contact destination.</p>`;
    $("inc-detail").innerHTML = "";
    return;
  }
  $("inc-list").innerHTML = data.incidents.map((i) => `
    <div class="inc ${i.id === openIncident ? "sel" : ""}" data-inc="${i.id}">
      <div class="inc-head">
        <span class="inc-title">#${i.id} ${esc(i.title || "")}</span>
        <span class="tag ${BAND_CLASS[i.risk_band] || "b-low"}">${esc(i.risk_band || "")}</span>
      </div>
      ${riskBar(i.risk_score || 0, i.risk_band)}
      <div class="hint">${i.event_count} event(s) · ${fmtTime(i.updated_utc)}
        ${i.closed_utc ? "· closed" : "· open"}</div>
    </div>`).join("");

  for (const el of document.querySelectorAll("[data-inc]")) {
    el.onclick = () => { openIncident = Number(el.dataset.inc); loadIncidents(); };
  }
  if (openIncident === null) openIncident = data.incidents[0].id;
  await showIncident(openIncident);
}

async function showIncident(id) {
  let d;
  try {
    d = await fetch(`/api/incident/${id}`).then((r) => r.json());
  } catch (e) { return; }

  const ex = d.explanation || {};
  const risk = d.risk || {};
  const breakdown = (ex.breakdown || []).map((b) => `
    <div class="comp">
      <div class="comp-head"><span>${esc(b.label)}</span>
        <span class="num">${b.points} / ${b.of}</span></div>
      <div class="riskbar b-comp"><div style="width:${pct(100 * b.points / b.of)}"></div></div>
      <div class="hint">${esc(b.detail || "")}</div>
    </div>`).join("");

  const chain = (d.events || []).map((e, idx) => `
    ${idx ? '<div class="arrow">↓</div>' : ""}
    <div class="step">
      <span class="tag">${esc(e.source)}/${esc(e.kind)}</span>
      <span class="tag sev-${esc(e.severity)}">${esc(e.severity)}</span>
      <span class="step-what">${esc(e.process_name || "")} ${esc(e.path || e.dest_host
        || e.dest_ip || "")}</span>
      <span class="hint">${fmtTime(e.ts_utc)}</span>
    </div>`).join("");

  $("inc-detail").innerHTML = `
    <div class="panel">
      <h2>incident #${d.id} · ${esc(d.title || "")}</h2>
      <div class="inc-score">
        <div class="num big ${BAND_CLASS[d.risk_band] || "b-low"}">${d.risk_score ?? 0}</div>
        <div><div class="lbl">${esc(d.risk_band || "")}</div>
          <div class="hint">${esc(ex.summary || "")}</div></div>
      </div>
    </div>

    <div class="panel">
      <h2>why matrix flagged this</h2>
      <ul class="reasons">${(ex.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
      ${(ex.not_available || []).length ? `<h2 style="margin-top:14px">not available</h2>
        <ul class="reasons dim">${ex.not_available.map((a) =>
          `<li>${esc(a.label)} — ${esc(a.reason)}</li>`).join("")}</ul>
        <p class="hint">Listed so a low score is never mistaken for "everything was
          checked and came back clean".</p>` : ""}
    </div>

    <div class="split">
      <div class="panel"><h2>risk breakdown</h2>${breakdown
        || '<p class="hint">no components contributed</p>'}
        ${risk.capped ? '<p class="hint">Only one signal fired — a single model cannot reach CRITICAL alone.</p>' : ""}
      </div>
      <div class="panel"><h2>event chain · ${(d.events || []).length}</h2>
        <div class="chain">${chain}</div></div>
    </div>`;
}

// ---------- assistant view ----------

async function loadAssistant() {
  let status;
  try {
    status = await fetch("/api/assistant").then((r) => r.json());
  } catch (e) {
    $("asst-provider").textContent = "lost connection to Matrix";
    return;
  }
  // Being explicit about whether a model is involved matters: an answer that was reworded
  // by an LLM and one composed from templates deserve different amounts of trust.
  $("asst-provider").innerHTML = status.uses_language_model
    ? `Wording by <b>${esc(status.provider)}</b> (${esc(status.provider_reason)}). Facts are
       always retrieved from your database first — the model only rephrases them.`
    : `No language model in use — answers are composed directly from your data
       (${esc(status.provider_reason || "template renderer")}). Nothing is sent anywhere.`;
  $("asst-suggest").innerHTML = (status.suggestions || [])
    .map((s) => `<button class="btn sug">${esc(s)}</button>`).join("");
  for (const b of document.querySelectorAll(".sug")) {
    b.onclick = () => { $("asst-q").value = b.textContent; askAssistant(); };
  }
}

async function askAssistant() {
  const question = $("asst-q").value.trim();
  if (!question) return;
  $("asst-answer-panel").hidden = false;
  $("asst-answer").textContent = "retrieving…";
  $("asst-meta").textContent = "";
  let res;
  try {
    res = await fetch("/api/assistant", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question }),
    }).then((r) => r.json());
  } catch (e) {
    $("asst-answer").textContent = "could not reach Matrix";
    return;
  }

  $("asst-answer").textContent = res.answer || "";
  const bits = [];
  if (res.tool) bits.push(`tool: ${res.tool} (${res.tool_description || ""})`);
  if (res.confidence !== undefined) bits.push(`match ${res.confidence}`);
  bits.push(res.rewritten_by_model
    ? `reworded by ${res.provider}` : "composed from retrieved data, no model");
  if (res.row_count) bits.push(`${res.row_count} rows retrieved`);
  $("asst-meta").textContent = bits.join(" · ");

  // If the router could not match, show what it can do rather than guessing.
  if (!res.tool && res.tools) {
    $("asst-suggest").innerHTML = res.tools
      .map((t) => `<button class="btn sug">${esc(t.description)}</button>`).join("");
    for (const b of document.querySelectorAll(".sug")) {
      b.onclick = () => { $("asst-q").value = b.textContent; askAssistant(); };
    }
  }

  const rows = res.rows || [];
  $("asst-evidence-panel").hidden = !rows.length;
  $("asst-rows").innerHTML = rows.map((r) => `<tr>
      <td class="time">${r.ts_utc ? fmtTime(r.ts_utc) : ""}</td>
      <td><span class="tag">${esc(r.source || "")}/${esc(r.kind || "")}</span></td>
      <td><span class="tag sev-${esc(r.severity || "low")}">${esc(r.severity || "")}</span></td>
      <td>${esc(r.process_name || "")}</td>
      <td class="path">${esc(r.url || r.path || plain(r.detail) || "")}</td>
      <td class="dest">${esc(r.dest_host || r.dest_ip || "")}</td>
    </tr>`).join("");
  $("asst-facts").textContent = JSON.stringify(res.facts || {}, null, 2);
}

// ---------- settings view ----------

let settingsData = null;

async function loadSettings() {
  settingsData = await fetch("/api/settings").then((r) => r.json());
  const v = settingsData.values;

  $("s-startup").checked = settingsData.startup_enabled;
  $("s-startup-cmd").textContent = "registers: " + settingsData.startup_command;
  $("s-minsev").value = v.toast_min_severity;
  $("s-maxmin").value = v.toast_max_per_min;
  $("s-procsall").checked = !!v.procs_log_all;
  $("s-removable").checked = !!v.watch_removable;
  $("s-retention").value = v.retention_days;
  $("s-analysis").checked = !!v.analysis;
  $("s-sigma").value = v.spike_sigma;
  $("s-mindests").value = v.novelty_min_dests;
  $("s-warm").textContent = settingsData.analysis_warm
    ? "Baseline is warm — anomalies are being flagged."
    : `Still learning: nothing is flagged until Matrix has watched for ` +
      `${settingsData.analysis_warmup_hours}h, and hour-of-day baselines need ` +
      `several days to mean anything.`;
  $("s-path").textContent = "saved to " + settingsData.config_path;
  $("s-status").textContent = "";

  const on = new Set(v.collectors || []);
  const running = new Set(settingsData.running || []);
  $("s-collectors").innerHTML = Object.entries(settingsData.collectors_available)
    .map(([name, desc]) => {
      // Ticked but not running means unavailable (Sysmon channel unreadable, say).
      const note = on.has(name) && !running.has(name)
        ? '<span class="note bad-text">not available</span>'
        : (running.has(name) ? '<span class="note ok">running</span>' : "");
      return `<label class="row">
        <input type="checkbox" data-col="${esc(name)}" ${on.has(name) ? "checked" : ""}>
        <span><b>${esc(name)}</b> — ${esc(desc)}</span>${note}</label>`;
    }).join("");

  renderMute();
  $("s-minsev").onchange = renderMute;  // the "below threshold" notes depend on it
}

function renderMute() {
  const muted = new Set(settingsData.values.mute || []);
  const minRank = SEV_RANK[$("s-minsev").value] ?? 1;
  $("s-mute").innerHTML = Object.entries(settingsData.catalog).sort()
    .map(([source, kinds]) => {
      const rows = kinds.sort((a, b) => a.kind.localeCompare(b.kind)).map((k) => {
        const id = `${source}/${k.kind}`;
        const off = muted.has(id) || muted.has(source);
        const quiet = SEV_RANK[k.severity] < minRank
          ? '<span class="note">never toasts at this threshold</span>'
          : `<span class="note sev-${k.severity}">${k.severity}</span>`;
        return `<label class="row">
          <input type="checkbox" data-mute="${esc(id)}" ${off ? "" : "checked"}>
          <span>${esc(k.kind)}</span>${quiet}</label>`;
      }).join("");
      return `<div class="grp"><h3>${esc(source)}</h3>${rows}</div>`;
    }).join("");
}

async function saveSettings() {
  const payload = {
    startup: $("s-startup").checked,
    collectors: [...document.querySelectorAll("[data-col]")]
      .filter((c) => c.checked).map((c) => c.dataset.col),
    mute: [...document.querySelectorAll("[data-mute]")]
      .filter((c) => !c.checked).map((c) => c.dataset.mute),
    toast_min_severity: $("s-minsev").value,
    toast_max_per_min: Number($("s-maxmin").value),
    procs_log_all: $("s-procsall").checked,
    watch_removable: $("s-removable").checked,
    retention_days: Number($("s-retention").value),
    analysis: $("s-analysis").checked,
    spike_sigma: Number($("s-sigma").value),
    novelty_min_dests: Number($("s-mindests").value),
  };
  $("s-status").textContent = "saving…";
  try {
    const res = await fetch("/api/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }).then((r) => r.json());
    settingsData = res;
    await loadSettings();
    $("s-status").innerHTML = res.error
      ? `<span class="bad-text">${esc(res.error)}</span>`
      : '<span class="ok">saved · applied live</span>';
  } catch (e) {
    $("s-status").innerHTML = '<span class="bad-text">save failed</span>';
  }
}

// ---------- wiring ----------

let debounce;
// Any change to what is being listed sends you back to page 1 -- staying on page 7 of a
// different result set is never what you meant.
$("q").oninput = () => {
  clearTimeout(debounce);
  debounce = setTimeout(() => goToPage(0), 300);
};
$("sev").onchange = () => goToPage(0);
$("prev").onclick = () => goToPage(page - 1);
$("next").onclick = () => goToPage(page + 1);
$("p-pause").onclick = () => fetch("/api/pause", { method: "POST" }).then(() => refresh());
$("s-save").onclick = saveSettings;

renderTabs();
refresh();
setInterval(() => {
  const view = currentView();
  if (view === "events") refresh({ fromTimer: true });
  else if (view === "incidents" && openIncident === null) loadIncidents();
  else refresh({ fromTimer: true });   // header pills only
}, 2000);
// The AI and incident views are read-mostly and their content shifts under the cursor if
// re-rendered every 2s while you are reading an explanation. Refreshed on entry and on
// demand instead.
$("ai-refresh").onclick = loadAI;
$("inc-refresh").onclick = () => { openIncident = null; loadIncidents(); };
$("asst-ask").onclick = askAssistant;
$("asst-q").onkeydown = (e) => { if (e.key === "Enter") askAssistant(); };
