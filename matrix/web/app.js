"use strict";

const TABS = [
  { label: "ALL",       source: "" },
  { label: "FILES",     source: "files" },
  { label: "DOWNLOADS", source: "downloads" },
  { label: "NETWORK",   source: "network" },
  { label: "UPLOADS",   source: "correlate" },
  { label: "SECURITY",  source: "persistence,devices,procs" },
  { label: "SYSMON",    source: "sysmon" },
];

const $ = (id) => document.getElementById(id);
let active = 0;
let timer = null;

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

const params = () => {
  const p = new URLSearchParams();
  if (TABS[active].source) p.set("source", TABS[active].source);
  if ($("q").value.trim()) p.set("q", $("q").value.trim());
  if ($("sev").value) p.set("severity", $("sev").value);
  return p;
};

// ---------- rendering ----------

function renderTabs() {
  $("tabs").innerHTML = "";
  TABS.forEach((t, i) => {
    const b = document.createElement("button");
    b.textContent = t.label;
    if (i === active) b.className = "active";
    b.onclick = () => { active = i; renderTabs(); refresh(); };
    $("tabs").appendChild(b);
  });
}

function renderBars(hourly) {
  const counts = new Map(hourly.map((h) => [h.h, h.c]));
  const now = new Date();
  const cells = [];
  for (let i = 23; i >= 0; i--) {
    const d = new Date(now.getTime() - i * 3600e3);
    const key = d.toISOString().slice(0, 13);
    cells.push([key, counts.get(key) || 0, d]);
  }
  const max = Math.max(1, ...cells.map((c) => c[1]));
  $("bars").innerHTML = cells.map(([, c, d]) =>
    `<div style="height:${Math.max(2, (c / max) * 100)}%" ` +
    `data-t="${d.getHours()}:00 · ${c} events"></div>`).join("");
}

function renderList(el, items, empty) {
  el.innerHTML = items.length
    ? items.map(([a, b]) => `<li><span>${a}</span><span>${b}</span></li>`).join("")
    : `<li class="empty">${empty}</li>`;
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
    const dest = [r.dest_host || r.dest_ip, r.dest_port ? ":" + r.dest_port : ""].join("");
    const what = r.url || r.path || "";
    return `<tr class="${inferred ? "inferred" : ""}" title="${esc(r.detail || "")}">
      <td class="time">${fmtTime(r.ts_utc)}</td>
      <td><span class="tag">${r.source}/${r.kind}</span>${
        inferred ? '<span class="guess">inferred</span>' : ""}</td>
      <td><span class="tag sev-${r.severity}">${r.severity}</span></td>
      <td>${esc(r.process_name || "")}</td>
      <td class="path">${esc(what)}</td>
      <td class="dest">${esc(dest)}</td>
      <td class="num">${fmtBytes(r.bytes)}</td>
    </tr>`;
  }).join("");
  $("rowcount").textContent = `${rows.length} rows`;
}

const esc = (s) => String(s).replace(/[&<>"]/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

// ---------- polling ----------

async function refresh() {
  const p = params();
  p.set("limit", "300");
  try {
    const [rows, stats, state] = await Promise.all([
      fetch("/api/events?" + p).then((r) => r.json()),
      fetch("/api/stats").then((r) => r.json()),
      fetch("/api/state").then((r) => r.json()),
    ]);
    renderRows(rows);
    renderBars(stats.hourly);

    const bySev = Object.fromEntries(stats.by_severity.map((s) => [s.severity, s.c]));
    $("c-total").textContent = stats.total;
    $("c-24h").textContent = stats.by_severity.reduce((a, s) => a + s.c, 0);
    $("c-med").textContent = bySev.medium || 0;
    $("c-high").textContent = bySev.high || 0;

    renderList($("alerts"),
      stats.alerts.map((a) => [`${a.source}/${a.kind} · ${esc(a.path || a.process_name || "")}`,
                               fmtTime(a.ts_utc)]),
      "nothing flagged");
    renderList($("dests"),
      stats.top_dests.map((d) => [esc(d.host), d.c + "×"]),
      "no outbound traffic recorded");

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
    $("foot").textContent =
      `watching ${state.watch_dirs.length} folders · collectors: ` +
      `${state.collectors.join(" ")} · csv archive: ${state.history_dir}`;
  } catch (e) {
    $("foot").textContent = "lost connection to Matrix (is the tray app still running?)";
  }
  $("export").href = "/api/export.csv?" + params();
}

let debounce;
$("q").oninput = () => { clearTimeout(debounce); debounce = setTimeout(refresh, 300); };
$("sev").onchange = refresh;
$("p-pause").onclick = () => fetch("/api/pause", { method: "POST" }).then(refresh);

renderTabs();
refresh();
timer = setInterval(refresh, 2000);
