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
  { label: "SETTINGS",  settings: true },
];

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
      const settings = !!TABS[active].settings;
      $("settings-view").hidden = !settings;
      $("events-view").hidden = settings;
      settings ? loadSettings() : refresh();
    };
    $("tabs").appendChild(b);
  });
}

// ---------- events view ----------

function renderBars(hourly) {
  const counts = new Map(hourly.map((h) => [h.h, h.c]));
  const now = new Date();
  const cells = [];
  for (let i = 23; i >= 0; i--) {
    const d = new Date(now.getTime() - i * 3600e3);
    cells.push([counts.get(d.toISOString().slice(0, 13)) || 0, d]);
  }
  const max = Math.max(1, ...cells.map((c) => c[0]));
  $("bars").innerHTML = cells.map(([c, d]) =>
    `<div style="height:${Math.max(2, (c / max) * 100)}%" ` +
    `data-t="${d.getHours()}:00 · ${c} events"></div>`).join("");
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
  const onSettings = !!TABS[active].settings;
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
setInterval(() => refresh({ fromTimer: true }), 2000);
