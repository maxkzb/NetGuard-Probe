"use strict";

const paths = {
  shield: "M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3ZM9 12l2 2 4-5",
  inbox: "M4 4h16v16H4ZM4 13h5l2 3h2l2-3h5",
  devices: "M3 4h18v12H3ZM8 21h8M12 16v5",
  evidence: "M14 3H5v18h14V8l-5-5ZM14 3v5h5M8 12h8M8 16h5",
  intelligence:
    "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c4 4 4 14 0 18-4-4-4-14 0-18",
  reports: "M5 3h14v18H5ZM8 7h8M8 11h8M8 15h4",
  search: "m21 21-5-5M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14",
  plus: "M12 5v14M5 12h14",
  upload: "M12 16V3M7 8l5-5 5 5M4 15v6h16v-6",
  lock: "M6 10h12v11H6ZM8 10V7a4 4 0 0 1 8 0v3M12 14v3",
  clock: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM12 7v5l3 2",
  alert: "M12 3 2 21h20L12 3ZM12 9v5M12 17v.1",
  network:
    "M12 3v6M5 15v-4h14v4M3 15h4v5H3ZM10 3h4v4h-4ZM17 15h4v5h-4ZM12 11v4M10 15h4v5h-4",
  check: "m5 12 4 4L19 6",
  close: "m6 6 12 12M6 18 18 6",
  file: "M14 3H5v18h14V8l-5-5ZM14 3v5h5",
  refresh: "M20 8a8 8 0 0 0-14-3L3 8M3 3v5h5M4 16a8 8 0 0 0 14 3l3-3M16 16h5v5",
  filter: "M3 4h18l-7 8v8l-4-2v-6L3 4Z",
  activity: "M2 12h5l3-8 4 16 3-8h5",
  download: "M12 3v13M7 11l5 5 5-5M4 17v4h16v-4",
  info: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM12 11v6M12 7v.1",
  back: "m14 6-6 6 6 6",
  inspect:
    "M5 4h14v6M5 4v16h6M10 8H8M8 12h2M17 12a4 4 0 1 0 0 8 4 4 0 0 0 0-8Zm3 7 3 3",
  menu: "M4 6h16M4 12h16M4 18h16",
  packet: "M4 7h16v12H4ZM4 7l8 5 8-5M8 3h8",
  notes: "M5 3h14v14l-4 4H5ZM9 8h6M9 12h6M14 21v-5h5",
  link: "m10 14 4-4M9 7l2-2a5 5 0 0 1 7 7l-2 2M15 17l-2 2a5 5 0 0 1-7-7l2-2",
};
const icon = (name, cls = "") =>
  `<svg class="icon ${cls}" viewBox="0 0 24 24" aria-hidden="true"><path d="${paths[name] || paths.file}"/></svg>`;
const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const fmt = (n) => Number(n || 0).toLocaleString("en-GB");
const bytes = (n) =>
  n < 1024
    ? `${fmt(n)} B`
    : n < 1048576
      ? `${(n / 1024).toFixed(1)} KB`
      : `${(n / 1048576).toFixed(1)} MB`;
const time = (value) =>
  new Date(value).toLocaleTimeString("en-GB", {
    hour12: false,
    timeZone: "UTC",
  });
const date = (value) =>
  new Date(value).toLocaleDateString("en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    timeZone: "UTC",
  });
const fullDate = (value) => `${date(value)} · ${time(value)} UTC`;
const shortTime = (value) => time(value).slice(0, 5);
const labels = {
  established: "Connection observed",
  attempted: "Attempt observed",
  blocked: "Sinkhole response",
  dns_only: "DNS evidence only",
  scan: "Port probing",
  syn_flood: "SYN activity",
  open: "Open",
  investigating: "Investigating",
  resolved: "Resolved",
  dismissed: "Dismissed",
};
const state = {
  token: "",
  runs: [],
  workspace: null,
  snapshots: [],
  view: "inbox",
  case: null,
  query: "",
  severity: "all",
  status: "all",
  eventQuery: "",
  kind: "",
  offset: 0,
  language: "en",
  drawer: null,
  drawerTab: "decoded",
  casePage: 0,
};
let renderEpoch = 0,
  snapshotRequest = 0,
  workspaceRequest = 0,
  searchTimer,
  toastTimer,
  previousFocus;
const $ = (selector) => document.querySelector(selector);
const main = $("#main");

async function api(path, options = {}) {
  const headers = { ...options.headers };
  if (options.method && options.method !== "GET")
    headers["X-NetGuard-Token"] = state.token;
  if (options.json !== undefined) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(options.json);
    delete options.json;
  }
  const response = await fetch(path, { ...options, headers });
  const data = await response.json();
  if (!response.ok)
    throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

function notify(message, error = false) {
  clearTimeout(toastTimer);
  const toast = $("#toast");
  toast.textContent = message;
  toast.className = "toast" + (error ? " error" : "");
  toast.hidden = false;
  toastTimer = setTimeout(() => (toast.hidden = true), error ? 10000 : 4500);
}

function navigate(view, identifier = "") {
  const next = `#/${view}${identifier ? "/" + encodeURIComponent(identifier) : ""}`;
  if (location.hash === next) route();
  else location.hash = next;
  $(".sidebar").classList.remove("visible");
}

function pill(value, label) {
  return `<span class="pill ${esc(value)}">${esc(label || labels[value] || value)}</span>`;
}
function nameFor(ip) {
  return state.workspace?.device_names?.[ip] || "Network device";
}
function runTag() {
  return state.workspace?.demo
    ? '<span class="tag">SIMULATED DATASET</span>'
    : '<span class="tag muted">IMPORTED EVIDENCE</span>';
}
function header(
  title,
  subtitle,
  actions = "",
  eyebrow = "INVESTIGATION WORKSPACE",
) {
  return `<div class="page-title"><div><div class="eyebrow">${esc(eyebrow)}</div><h1>${esc(title)}</h1><p>${esc(subtitle)}</p></div><div class="title-actions">${actions || runTag()}</div></div>`;
}
function empty(title, body, action = "") {
  return `<div class="empty">${icon("inbox")}<h2>${esc(title)}</h2><p>${esc(body)}</p>${action}</div>`;
}
function statistic(label, value, foot, symbol, action, color = "") {
  return `<button class="stat" data-action="${action}"><div class="stat-head"><span>${label}</span><span class="stat-icon ${color}">${icon(symbol)}</span></div><div class="stat-value">${value}</div><div class="stat-foot">${foot}</div></button>`;
}

function navigation() {
  const count =
    state.workspace?.cases.filter((c) =>
      ["open", "investigating"].includes(c.status),
    ).length || 0;
  $("#navigation").innerHTML = [
    ["honeypot", "network", "Honeypot sessions"],
    ["inbox", "inbox", "Investigation inbox"],
    ["devices", "devices", "Devices"],
    ["evidence", "evidence", "Evidence explorer"],
    ["intelligence", "intelligence", "Intelligence"],
    ["reports", "reports", "Reports"],
  ]
    .map(
      ([view, symbol, label]) =>
        `<a href="#/${view}" class="nav-item ${state.view === view || (view === "inbox" && state.view === "case") || (view === "honeypot" && state.view === "session") ? "active" : ""}" ${state.view === view ? 'aria-current="page"' : ""}>${icon(symbol)}<span>${label}</span>${view === "inbox" ? `<span class="nav-count">${count}</span>` : ""}</a>`,
    )
    .join("");
}

async function loadRuns(preferred) {
  [state.runs, state.snapshots] = await Promise.all([
    api("/api/runs"),
    api("/api/intelligence"),
  ]);
  const saved = localStorage.getItem("netguard-run");
  const id = [preferred, state.workspace?.id, saved, state.runs[0]?.id].find(
    (id) => state.runs.some((r) => r.id === id),
  );
  $("#run-select").innerHTML = state.runs.length
    ? state.runs
        .map(
          (r) =>
            `<option value="${esc(r.id)}" ${r.id === id ? "selected" : ""}>${esc(r.name)}</option>`,
        )
        .join("")
    : '<option value="">No datasets yet</option>';
  if (id) await loadWorkspace(id);
  else state.workspace = null;
}

async function loadWorkspace(id) {
  const request = ++workspaceRequest;
  const workspace = await api("/api/runs/" + encodeURIComponent(id));
  if (request !== workspaceRequest) return false;
  state.workspace = workspace;
  state.casePage = 0;
  localStorage.setItem("netguard-run", id);
  $("#run-select").value = id;
  $("#dataset-footnote").textContent = state.workspace.demo
    ? `Simulated data · ${date(state.workspace.summary.first_seen)}`
    : `Source SHA-256 · ${state.workspace.sha256.slice(0, 10)}`;
  navigation();
  return true;
}

async function route() {
  const ticket = ++renderEpoch;
  const [, view = "honeypot", encoded = ""] = location.hash.split("/");
  state.view = [
    "honeypot",
    "session",
    "inbox",
    "devices",
    "device",
    "evidence",
    "intelligence",
    "reports",
    "case",
  ].includes(view)
    ? view
    : "inbox";
  const identifier = decodeURIComponent(encoded);
  const hpView = ["honeypot", "session"].includes(state.view);
  $("#run-select").hidden = hpView;
  $(".workspace-label").textContent = hpView
    ? "HONEYPOT MONITORING"
    : "WORKSPACE";
  $("#import-button").dataset.action = hpView ? "hp-import" : "import";
  $("#import-button").innerHTML =
    icon("plus") + (hpView ? "Import Cowrie log" : "Import evidence");
  navigation();
  document.title = `${state.view === "case" ? "Case investigation" : state.view.charAt(0).toUpperCase() + state.view.slice(1)} · NetGuard Triage`;
  try {
    if (hpView) {
      if (state.view === "session") await hpSession(identifier);
      else await hpOverview();
      return;
    }
    if (!state.workspace && !["intelligence"].includes(state.view)) {
      main.innerHTML =
        header(
          "Your investigation workspace",
          "Start with the bundled lab, or import indicators and your own network evidence.",
        ) +
        `<section class="panel">${empty("Start an investigation", "The demonstration runs entirely on this device and includes a complete packet capture.", `<button class="button primary" data-action="demo">${icon("activity")}Load demonstration</button> <button class="button" data-action="nav" data-view="intelligence">Import intelligence</button>`)}</section>`;
      return;
    }
    if (state.view === "case") {
      const result = await api("/api/cases/" + encodeURIComponent(identifier));
      if (ticket !== renderEpoch) return;
      if (result.run_id !== state.workspace.id)
        await loadWorkspace(result.run_id);
      state.case = result;
      renderCase();
    } else if (state.view === "inbox") renderInbox();
    else if (state.view === "devices") renderDevices();
    else if (state.view === "device") renderDevice(identifier);
    else if (state.view === "evidence") await renderEvidence();
    else if (state.view === "intelligence") await renderIntelligence();
    else if (state.view === "reports") renderReports();
  } catch (error) {
    if (ticket !== renderEpoch) return;
    main.innerHTML =
      header("This view could not be opened", error.message) +
      `<button class="button" data-action="nav" data-view="inbox">Return to inbox</button>`;
    notify(error.message, true);
  }
}

function trafficChart() {
  const s = state.workspace.summary,
    top = Math.max(...s.traffic.map((b) => b.events), 1);
  if (s.timestamp_known === false)
    return `<section class="panel"><div class="panel-head"><h2>Capture timing unavailable</h2></div><div class="panel-content"><p class="recommendation">This flow export contains durations without complete wall-clock timestamps. Findings use the original aggregation windows; a chronological packet timeline cannot be reconstructed.</p></div></section>`;
  const begin = new Date(s.first_seen).getTime() / 1000,
    duration = Math.max(s.duration_seconds, 1);
  const flagged = new Set(
    state.workspace.cases.map((c) =>
      Math.min(
        31,
        Math.floor(
          ((new Date(c.first_seen).getTime() / 1000 - begin) / duration) * 32,
        ),
      ),
    ),
  );
  const bars = s.traffic
    .map((b, i) => {
      const h = Math.max(2, (b.events / top) * 80),
        x = 12 + i * 19;
      return `<rect x="${x}" y="${96 - h}" width="10" height="${h}" rx="2" fill="${flagged.has(i) ? "#d89a77" : "#abc6d4"}"><title>${time(new Date(b.time * 1000))} UTC: ${b.events} events</title></rect>`;
    })
    .join("");
  return `<section class="panel"><div class="panel-head"><div><h2>Observed network activity</h2><p>${date(s.first_seen)} · ${shortTime(s.first_seen)}–${shortTime(s.last_seen)} UTC</p></div><div class="legend"><span><i class="swatch"></i>Evidence events</span><span><i class="swatch orange"></i>Finding begins</span></div></div><div class="chart-body"><svg class="chart" viewBox="0 0 630 110" preserveAspectRatio="none" role="img" aria-label="Event counts across the imported dataset"><path class="chart-grid" d="M0 16H630M0 56H630M0 96H630"/>${bars}</svg><div class="chart-labels"><span>${time(s.first_seen)}</span><span>${time(new Date((begin + duration / 2) * 1000))}</span><span>${time(s.last_seen)} UTC</span></div></div></section>`;
}

function caseRows(cases) {
  return cases
    .map(
      (c) =>
        `<tr><td><div class="case-identity"><span class="severity-icon ${c.severity}">${icon(c.outcome === "blocked" ? "shield" : c.outcome === "scan" ? "network" : "alert")}</span><button class="case-open" data-case="${esc(c.id)}"><strong>${esc(c.title)}</strong><span class="case-sub">${esc(c.domain || c.category.replaceAll("_", " "))} · ${c.evidence_ids.length} supporting events</span></button></div></td><td><button class="case-open mono" data-device="${esc(c.src_ip)}">${esc(c.src_ip)}</button><span class="case-sub">${esc(nameFor(c.src_ip))}</span></td><td>${pill(c.severity, c.severity[0].toUpperCase() + c.severity.slice(1))}</td><td>${pill(c.outcome)}</td><td>${pill(c.status)}</td><td class="mono muted">${c.timestamp_known === false ? "Unknown" : time(c.first_seen)}</td></tr>`,
    )
    .join("");
}
function caseTable(cases, full = true, paginate = false) {
  if (!cases.length)
    return empty(
      "No matching findings",
      "Adjust your filters, or inspect the evidence explorer for the complete dataset.",
    );
  const page = paginate
    ? Math.min(state.casePage, Math.floor((cases.length - 1) / 100))
    : 0;
  if (paginate) state.casePage = page;
  const shown = paginate ? cases.slice(page * 100, page * 100 + 100) : cases;
  const pagination =
    paginate && cases.length > 100
      ? `<div class="pagination"><span>Showing ${page * 100 + 1}–${page * 100 + shown.length} of ${fmt(cases.length)} findings</span><div class="actions"><button class="button small" data-action="case-previous" ${page === 0 ? "disabled" : ""}>Previous findings</button><button class="button small" data-action="case-next" ${(page + 1) * 100 >= cases.length ? "disabled" : ""}>Next findings</button></div></div>`
      : "";
  return `<div class="table-wrap"><table aria-label="Investigation findings"><thead><tr><th>Finding</th><th>Source device</th><th>Priority</th><th>Observed outcome</th><th>Status</th><th>First seen · UTC</th></tr></thead><tbody>${caseRows(shown)}</tbody></table></div>${pagination}${full ? `<div class="table-foot"><span>${cases.length} findings · ${state.workspace.summary.event_count} evidence events</span><span>${icon("info")}Findings require analyst review</span></div>` : ""}`;
}
function filteredCases() {
  return state.workspace.cases.filter(
    (c) =>
      (state.severity === "all" || c.severity === state.severity) &&
      (state.status === "all" ||
        (state.status === "active" &&
          ["open", "investigating"].includes(c.status)) ||
        c.status === state.status) &&
      [c.title, c.src_ip, c.domain, c.category, c.outcome]
        .join(" ")
        .toLowerCase()
        .includes(state.query.toLowerCase()),
  );
}
function refreshCaseTable() {
  $("#case-table").innerHTML = caseTable(filteredCases(), true, true);
}

function qualityNotice() {
  const metadata = state.workspace.metadata;
  const warnings = Object.entries(metadata.warnings || {});
  if (!warnings.length) return "";
  const skipped = metadata.skipped
    ? `${fmt(metadata.skipped)} of ${fmt(metadata.packet_count)} packets were not decoded. `
    : "";
  return `<div class="callout warning" style="margin-bottom:20px" role="note"><strong>Visibility limitations:</strong> ${esc(skipped)}${warnings
    .slice(0, 5)
    .map(([text, count]) => `${esc(text)} (${fmt(count)})`)
    .join(
      " · ",
    )}. Interpret missing follow-on activity with this coverage in mind.</div>`;
}
function renderInbox() {
  const w = state.workspace,
    s = w.summary,
    active = w.cases.filter((c) =>
      ["open", "investigating"].includes(c.status),
    ),
    high = active.filter((c) => c.severity === "high").length;
  main.innerHTML =
    header(
      "Investigation inbox",
      "Review network findings and follow the evidence.",
      `${runTag()}<button class="button" data-action="demo">${icon("activity")}Demo lab</button>`,
    ) +
    qualityNotice() +
    `<div class="stats">${statistic("Findings to review", fmt(active.length), `<em class="warm">${high} high priority</em><span>· analyst review required</span>`, "alert", "open-cases", "orange")}${statistic("Devices observed", fmt(s.devices.length), "Hosts visible in this dataset", "devices", "devices")}${statistic("Evidence events", fmt(s.event_count), `${bytes(s.total_bytes)} observed · ${fmt(s.dns_events)} DNS events`, "packet", "evidence")}${statistic("Sinkhole responses", fmt(w.cases.filter((c) => c.outcome === "blocked").length), "Matched to configured sinkhole addresses", "shield", "blocked-cases", "teal")}</div>` +
    `<div class="overview-row">${trafficChart()}<section class="panel scope-card"><div class="scope-icon">${icon("inspect")}</div><h2>Context before conclusions</h2><p>A DNS lookup, a blocked attempt, and an established connection tell different stories.</p><div class="scope-meta">${w.demo ? `${fmt(state.snapshots.find((s) => s.id === w.snapshot_id)?.domain_count || 0)} simulated domain indicators` : "Immutable intelligence snapshot"}</div><button class="button text" data-action="nav" data-view="intelligence">Inspect intelligence ${icon("intelligence")}</button></section></div>` +
    `<div class="section-top"><div><h2>Investigation queue <span class="count-badge">${w.cases.length}</span></h2><p>Prioritized by evidence and observed behavior.</p></div><div class="toolbar"><label class="filter-search">${icon("search")}<input id="case-search" type="search" value="${esc(state.query)}" placeholder="Filter findings" aria-label="Filter findings"></label><select id="severity-filter" aria-label="Filter priority">${[
      ["all", "All priorities"],
      ["high", "High"],
      ["medium", "Medium"],
      ["low", "Low"],
    ]
      .map(
        ([v, l]) =>
          `<option value="${v}" ${state.severity === v ? "selected" : ""}>${l}</option>`,
      )
      .join(
        "",
      )}</select><select id="status-filter" aria-label="Filter case status">${["all", "active", "open", "investigating", "resolved", "dismissed"].map((v) => `<option value="${v}" ${state.status === v ? "selected" : ""}>${v === "all" ? "All statuses" : v === "active" ? "Needs review" : labels[v]}</option>`).join("")}</select></div></div><section class="panel" id="case-table">${caseTable(filteredCases(), true, true)}</section>`;
  $("#case-search").addEventListener("input", (e) => {
    state.query = e.target.value;
    state.casePage = 0;
    refreshCaseTable();
  });
  $("#severity-filter").addEventListener("change", (e) => {
    state.severity = e.target.value;
    state.casePage = 0;
    refreshCaseTable();
  });
  $("#status-filter").addEventListener("change", (e) => {
    state.status = e.target.value;
    state.casePage = 0;
    refreshCaseTable();
  });
}

function reportLinks(c, language = state.language) {
  const base = `/api/cases/${encodeURIComponent(c.id)}/report?lang=${language}`;
  return `<a class="button small soft" target="_blank" rel="noopener" href="${base}&format=html">${icon("reports")}View report</a><a class="button small" href="${base}&format=md">${icon("download")}Markdown</a><a class="button small" href="${base}&format=json" aria-label="Download JSON report">JSON</a>`;
}
function languageSelect() {
  return `<select class="report-language" id="report-language" aria-label="Report language"><option value="en" ${state.language === "en" ? "selected" : ""}>English report</option><option value="pl" ${state.language === "pl" ? "selected" : ""}>Polski raport</option></select>`;
}
function evidenceRows(events) {
  return events
    .map(
      (e) =>
        `<li class="evidence-item"><button class="evidence-row" data-event="${esc(e.id)}"><span class="event-symbol">${icon(e.kind === "dns" ? "intelligence" : "packet")}</span><span class="event-description"><strong>${esc(e.summary)}</strong><small>${esc(e.src_ip)}:${e.src_port} · ${esc(e.dst_ip)}:${e.dst_port}${e.packet_number ? ` · Packet #${e.packet_number}` : ""}</small></span><span class="event-clock">${e.timestamp_known === false ? "Time unknown" : time(e.timestamp)}</span>${icon("inspect")}</button></li>`,
    )
    .join("");
}
function renderCase() {
  const c = state.case;
  const nodes =
    c.category === "LISTED_DOMAIN"
      ? [
          ["intelligence", "DNS observation", true],
          [
            "link",
            "Address correlation",
            ["established", "attempted", "blocked"].includes(c.outcome),
          ],
          [
            "shield",
            labels[c.outcome],
            c.outcome === "established" || c.outcome === "blocked",
          ],
        ]
      : [
          ["packet", "Source events", true],
          ["activity", "Window analysis", true],
          ["alert", "Pattern observed", true],
        ];
  main.innerHTML =
    `<button class="back-link" data-action="nav" data-view="inbox">${icon("back")}Investigation inbox</button><section class="panel case-header ${c.severity}"><div class="case-tags">${pill(c.severity, c.severity.toUpperCase() + " PRIORITY")}${pill(c.status)}${state.workspace.demo ? '<span class="tag muted">SIMULATED EVIDENCE</span>' : ""}</div><h1>${esc(c.title)}</h1><p>${esc(c.explanation)}</p><div class="case-meta"><span>${icon("devices")}<button class="case-open mono" data-device="${esc(c.src_ip)}">${esc(c.src_ip)}</button></span><span>${icon("clock")}${c.timestamp_known === false ? "Capture time unavailable" : fullDate(c.first_seen)}</span><span>${icon("evidence")}${c.evidence_ids.length} supporting events</span><span>${icon("file")}Case ${esc(c.id.slice(0, 8))}</span></div></section>` +
    `<div class="detail-grid"><div class="stack"><section class="panel"><div class="panel-head"><div><h2>Evidence timeline</h2><p>Trace the finding back to its original observations.</p></div>${pill(c.outcome)}</div><div class="panel-content"><div class="signal-flow">${nodes.map(([sym, label, observed]) => `<div class="signal-step"><div class="signal-node ${observed ? "" : "uncertain"}">${icon(sym)}</div>${esc(label)}</div>`).join("")}</div><ul class="evidence-list">${evidenceRows(c.evidence)}</ul><div class="callout">${icon("info")}${esc(c.connection_basis || "A statistical pattern is a lead for investigation; verify whether this activity was authorized.")}</div></div></section>` +
    `<section class="panel"><div class="panel-head"><h2>Analyst notes</h2><span class="subtle">Saved locally with the case</span></div><div class="panel-content">${c.notes.length ? c.notes.map((n) => `<div class="note"><time class="note-time">LOCAL ANALYST · ${fullDate(n.created_at)}</time>${esc(n.text)}</div>`).join("") : '<p class="muted" style="font-size:13px">No notes yet. Record what you verified and what remains uncertain.</p>'}<form id="note-form" class="note-editor"><label class="section-label" for="note-text">Add an investigation note</label><textarea id="note-text" maxlength="5000" required placeholder="What did you verify? What evidence supports your conclusion?"></textarea><button class="button primary" type="submit">${icon("notes")}Save note</button></form></div></section>` +
    `<section class="panel"><div class="panel-head"><h2>Source and rule provenance</h2></div><div class="panel-content"><dl class="definition-list"><dt>Source artifact</dt><dd>${esc(state.workspace.name)}</dd><dt>SHA-256</dt><dd class="mono break">${esc(state.workspace.sha256)}</dd><dt>Rule version</dt><dd class="mono">${esc(c.rule_version)}</dd><dt>Analysis time</dt><dd>${fmt(state.workspace.metadata.analysis_ms)} ms for this dataset</dd></dl><div style="margin-top:18px"><a class="button small" href="/api/runs/${state.workspace.id}/source">${icon("download")}Download original ${state.workspace.format === "pcap" ? "PCAP" : "log"}</a></div></div></section></div>` +
    `<div class="stack"><section class="panel"><div class="panel-head"><h2>Case management</h2></div><div class="panel-content"><label class="section-label" for="case-status">Investigation status</label><form id="status-form" class="status-form"><select id="case-status">${["open", "investigating", "resolved", "dismissed"].map((v) => `<option value="${v}" ${v === c.status ? "selected" : ""}>${labels[v]}</option>`).join("")}</select><button class="button" type="submit">Save</button></form><dl class="definition-list small"><dt>Source device</dt><dd>${esc(nameFor(c.src_ip))}</dd><dt>Observed result</dt><dd>${esc(labels[c.outcome])}</dd><dt>Domain</dt><dd class="mono">${esc(c.domain || "Not applicable")}</dd>${c.destination ? `<dt>Destination</dt><dd class="mono">${esc(c.destination)}</dd>` : ""}</dl></div></section>` +
    `<section class="panel"><div class="panel-head"><h2>Recommended next steps</h2></div><div class="panel-content"><p class="recommendation">${esc(c.recommendation)}</p></div></section>` +
    `${c.snapshot_id ? `<section class="panel"><div class="panel-head"><h2>Intelligence context</h2></div><div class="panel-content"><dl class="definition-list small"><dt>Matched entry</dt><dd class="mono">${esc(c.indicator)}</dd><dt>Source</dt><dd>${esc(c.intel_source)}</dd><dt>Known at</dt><dd>${fullDate(c.intelligence_known_at)}</dd></dl>${c.retrospective ? '<div class="callout warning" style="margin-top:15px">Retrospective match. This intelligence became available after the observed event.</div>' : ""}<button class="button text small" style="margin-top:13px" data-action="nav" data-view="intelligence">Inspect the snapshot ${icon("intelligence")}</button></div></section>` : ""}` +
    `<section class="panel"><div class="panel-head"><h2>Incident report</h2></div><div class="panel-content">${languageSelect()}<div class="report-actions" id="case-report-links">${reportLinks(c)}</div><p class="muted" style="font-size:11px;margin-top:13px">HTML reports can be printed or saved as PDF in your browser.</p></div></section>` +
    `<section class="panel"><div class="panel-head"><h2>Activity log</h2></div><div class="panel-content"><ul class="audit"><li>Case created from imported evidence<time>${fullDate(state.workspace.created_at)}</time></li>${c.audit.map((a) => `<li>${esc(a.action)}<time>${fullDate(a.created_at)}</time></li>`).join("")}</ul></div></section></div></div>`;
  $("#note-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = $("#note-text").value,
      button = e.submitter;
    button.disabled = true;
    try {
      state.case = await api(`/api/cases/${c.id}/notes`, {
        method: "POST",
        json: { text },
      });
      renderCase();
      notify("Investigation note saved.");
    } catch (error) {
      notify(error.message, true);
      button.disabled = false;
    }
  });
  $("#status-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    e.submitter.disabled = true;
    try {
      state.case = await api(`/api/cases/${c.id}`, {
        method: "PATCH",
        json: { status: $("#case-status").value, version: c.version },
      });
      await loadWorkspace(c.run_id);
      renderCase();
      notify("Case status saved.");
    } catch (error) {
      notify(error.message, true);
      e.submitter.disabled = false;
    }
  });
  $("#report-language").addEventListener("change", (e) => {
    state.language = e.target.value;
    $("#case-report-links").innerHTML = reportLinks(c);
  });
}

function renderDevices() {
  const devices = state.workspace.summary.devices;
  main.innerHTML =
    header(
      "Devices",
      "Explore hosts visible in the imported network evidence.",
    ) +
    `<div class="section-top"><div><h2>Observed devices <span class="count-badge">${devices.length}</span></h2><p>Private-address hosts are shown when present; names in the demo are illustrative.</p></div></div><div class="device-grid">${devices.map((d) => `<button class="device-card" data-device="${esc(d.ip)}"><div class="device-card-head"><div class="device-avatar">${icon("devices")}</div><div><h2>${esc(nameFor(d.ip))}</h2><span class="mono">${esc(d.ip)}</span></div></div><div>${d.case_ids.length ? pill("medium", `${d.case_ids.length} related finding${d.case_ids.length === 1 ? "" : "s"}`) : pill("blocked", "No findings in this dataset")}</div><div class="device-card-metrics"><span><b>${fmt(d.events)}</b> events</span><span><b>${d.domains.length}</b> domains</span><span><b>${bytes(d.bytes)}</b></span></div></button>`).join("")}</div>`;
}
function renderDevice(ip) {
  const device = state.workspace.summary.devices.find((d) => d.ip === ip);
  if (!device) {
    main.innerHTML = empty(
      "Device is outside the device inventory",
      "Use the evidence explorer to search for external peers.",
      `<button class="button" data-action="search-ip" data-ip="${esc(ip)}">Search ${esc(ip)}</button>`,
    );
    return;
  }
  const cases = state.workspace.cases.filter((c) => c.src_ip === ip);
  main.innerHTML =
    `<button class="back-link" data-action="nav" data-view="devices">${icon("back")}Devices</button>` +
    header(
      nameFor(ip),
      `${ip} · ${device.timestamp_known === false ? "Capture time unavailable" : "Observed " + fullDate(device.first_seen)}`,
      `<button class="button primary" data-action="search-ip" data-ip="${esc(ip)}">${icon("evidence")}Explore device evidence</button>`,
    ) +
    `<div class="stats">${statistic("Evidence events", fmt(device.events), "In this dataset", "packet", "evidence")}${statistic("Related findings", fmt(cases.length), "Each finding links to its evidence", "alert", "inbox", "orange")}${statistic("Domains observed", fmt(device.domains.length), "Visible DNS names", "intelligence", "intelligence")}${statistic("Network peers", fmt(device.peers.length), "Distinct observed addresses", "network", "evidence")}</div><div class="section-top"><h2>Related investigations</h2></div><section class="panel">${caseTable(cases)}</section><div class="overview-row" style="margin-top:23px"><section class="panel"><div class="panel-head"><h2>Observed domains</h2></div><div class="panel-content"><div class="chip-list">${device.domains.map((d) => `<button class="chip" data-action="search-ip" data-ip="${esc(d)}">${esc(d)}</button>`).join("") || '<span class="muted">No visible DNS names.</span>'}</div></div></section><section class="panel"><div class="panel-head"><h2>Address inventory</h2></div><div class="panel-content"><div class="chip-list">${device.peers.map((p) => `<span class="chip mono">${esc(p)}</span>`).join("")}</div></div></section></div>`;
}

async function renderEvidence() {
  main.innerHTML =
    header(
      "Evidence explorer",
      "Search the original observations. Every event retains its source reference.",
    ) +
    `<div class="section-top"><div><h2>Source observations</h2><p id="event-count">Loading evidence…</p></div><div class="toolbar"><label class="filter-search">${icon("search")}<input id="evidence-search" type="search" value="${esc(state.eventQuery)}" placeholder="Host, domain, or observation" aria-label="Search evidence"></label><select id="kind-filter" aria-label="Filter event type">${[
      ["", "All event types"],
      ["dns", "DNS"],
      ["packet", "Packets"],
      ["connection", "Zeek connections"],
      ["flow", "Flow summaries"],
    ]
      .map(
        ([v, l]) =>
          `<option value="${v}" ${state.kind === v ? "selected" : ""}>${l}</option>`,
      )
      .join(
        "",
      )}</select><a class="button" href="/api/runs/${state.workspace.id}/source">${icon("download")}Source file</a></div></div><section class="panel" id="event-table"><div class="empty"><span class="loader"></span></div></section>`;
  $("#evidence-search").addEventListener("input", (e) => {
    state.eventQuery = e.target.value;
    state.offset = 0;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(
      () => loadEvidence().catch((e) => notify(e.message, true)),
      200,
    );
  });
  $("#kind-filter").addEventListener("change", (e) => {
    state.kind = e.target.value;
    state.offset = 0;
    loadEvidence().catch((e) => notify(e.message, true));
  });
  await loadEvidence();
}
async function loadEvidence() {
  const run = state.workspace.id,
    query = state.eventQuery,
    kind = state.kind,
    offset = state.offset;
  const result = await api(
    "/api/events?" +
      new URLSearchParams({
        run_id: run,
        q: query,
        kind,
        offset: String(offset),
        limit: "100",
      }),
  );
  if (
    state.view !== "evidence" ||
    run !== state.workspace.id ||
    query !== state.eventQuery ||
    kind !== state.kind ||
    offset !== state.offset
  )
    return;
  $("#event-count").textContent =
    `${fmt(result.total)} matching events · ${state.workspace.name}`;
  $("#event-table").innerHTML = result.events.length
    ? `<div class="table-wrap"><table class="data-table" aria-label="Network evidence events"><thead><tr><th>Time · UTC</th><th>Type</th><th>Source</th><th>Destination</th><th>Observation</th><th>Bytes</th><th></th></tr></thead><tbody>${result.events.map((e) => `<tr><td class="mono">${e.timestamp_known === false ? "Unknown" : time(e.timestamp)}</td><td>${pill("", e.kind.toUpperCase())}</td><td><span class="mono">${esc(e.src_ip)}</span><span class="case-sub">Port ${e.src_port}</span></td><td><span class="mono">${esc(e.dst_ip)}</span><span class="case-sub">Port ${e.dst_port}</span></td><td><button class="event-button" data-event="${esc(e.id)}">${esc(e.summary)}</button><span class="case-sub">${e.packet_number ? `Packet #${e.packet_number}` : `${esc(e.protocol)} · ${e.packets} packets`}</span></td><td class="mono">${fmt(e.bytes)}</td><td><button class="icon-button" data-event="${esc(e.id)}" aria-label="Inspect event ${esc(e.id)}">${icon("inspect")}</button></td></tr>`).join("")}</tbody></table></div><div class="pagination"><span>Showing ${offset + 1}–${offset + result.events.length} of ${fmt(result.total)}</span><div class="actions"><button class="button small" data-action="previous" ${offset === 0 ? "disabled" : ""}>Previous</button><button class="button small" data-action="next" ${offset + result.events.length >= result.total ? "disabled" : ""}>Next</button></div></div>`
    : empty(
        "No matching evidence",
        "Try another host, domain, or event-type filter.",
      );
}

async function renderIntelligence() {
  const selected = state.workspace?.snapshot_id || state.snapshots[0]?.id;
  main.innerHTML =
    header(
      "Intelligence",
      "Inspect the exact domain indicators used during an investigation.",
      `<button class="button" data-action="import-intel">${icon("upload")}Import indicators</button><button class="button primary" data-action="refresh-cert">${icon("refresh")}Fetch CERT list</button>`,
    ) +
    `<div class="intel-grid"><section class="panel"><div class="panel-head"><div><h2>Domain intelligence snapshots</h2><p>Snapshots are immutable. Existing investigations retain their original context.</p></div></div><div class="panel-content"><label class="section-label" for="snapshot-select">Snapshot</label><select id="snapshot-select" class="full">${state.snapshots.map((s) => `<option value="${s.id}" ${s.id === selected ? "selected" : ""}>${esc(s.source)} · ${date(s.fetched_at)}</option>`).join("")}</select></div><div id="snapshot-content">${selected ? '<div class="empty"><span class="loader"></span></div>' : empty("No intelligence imported", "Import a text domain list or fetch the public CERT Polska warning list.")}</div></section>` +
    `<div class="stack"><section class="panel"><div class="panel-head"><h2>How matching works</h2></div><div class="panel-content"><p class="recommendation">A listed domain also matches its subdomains. Labels are normalized using IDNA; unrelated suffixes do not match.</p><div class="callout" style="margin-top:15px">A list match is an investigative lead. It does not establish infection or explain which process initiated a lookup.</div></div></section><section class="panel"><div class="panel-head"><h2>Historical context matters</h2></div><div class="panel-content"><p class="recommendation">Newly fetched intelligence does not rewrite old findings. Re-import evidence with another snapshot to run a separate, reproducible analysis. Later intelligence is labeled as retrospective.</p></div></section><section class="panel"><div class="panel-head"><h2>Public source</h2></div><div class="panel-content"><p class="recommendation">The CERT Polska warning list is fetched only when you request it. Your captures and case records are never sent with that request.</p><a class="button text small" href="https://cert.pl/lista-ostrzezen/" target="_blank" rel="noreferrer">Official source documentation ${icon("link")}</a><p class="muted" style="font-size:11px;margin-top:8px">Independent project. No affiliation or endorsement.</p></div></section></div></div>`;
  $("#snapshot-select").addEventListener("change", (e) =>
    loadSnapshot(e.target.value).catch((e) => notify(e.message, true)),
  );
  if (selected) await loadSnapshot(selected);
}
async function loadSnapshot(id, query = "") {
  const request = ++snapshotRequest;
  const snapshot = await api(
    `/api/intelligence/${id}?q=${encodeURIComponent(query)}`,
  );
  if (state.view !== "intelligence" || request !== snapshotRequest) return;
  $("#snapshot-content").innerHTML =
    `<div class="panel-content"><div class="source-heading">${icon("intelligence")}<div><h2>${fmt(snapshot.matching_domains)} ${query ? "matching" : "domain"} indicators</h2><p>Fetched ${fullDate(snapshot.fetched_at)}</p></div></div><dl class="definition-list small"><dt>SHA-256</dt><dd class="mono break">${esc(snapshot.sha256)}</dd><dt>Sinkholes</dt><dd>${snapshot.sinkhole_ips.map(esc).join(", ") || "None configured; no sinkhole verdict inferred"}</dd></dl><div class="field" style="margin-bottom:0"><label for="domain-search">Filter indicators</label><input id="domain-search" type="search" value="${esc(query)}" placeholder="Search domain names"></div></div><div>${snapshot.domains.map((d) => `<div class="domain-row">${icon("intelligence")}${esc(d.domain)}</div>`).join("") || '<div class="empty">No matching indicators.</div>'}</div><div class="table-foot"><span>${snapshot.domains.length} shown${snapshot.matching_domains > 200 ? " · refine the search to inspect more" : ""}</span><span>Label-boundary matching</span></div>`;
  const input = $("#domain-search");
  input.addEventListener("input", (e) => {
    const q = e.target.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(async () => {
      try {
        await loadSnapshot(id, q);
        const next = $("#domain-search");
        if (next && next.value === q) {
          next.focus();
          next.setSelectionRange(q.length, q.length);
        }
      } catch (error) {
        notify(error.message, true);
      }
    }, 300);
  });
}

function renderReports() {
  main.innerHTML =
    header(
      "Incident reports",
      "Export a concise account of the evidence, analyst notes, and remaining uncertainty.",
    ) +
    `<div class="section-top"><div><h2>Case reports <span class="count-badge">${state.workspace.cases.length}</span></h2><p>Reports use the current case status and notes. Source evidence remains unchanged.</p></div><div style="min-width:170px">${languageSelect()}</div></div><section class="panel"><div class="table-wrap"><table aria-label="Available incident reports"><thead><tr><th>Investigation</th><th>Status</th><th>Export</th></tr></thead><tbody>${state.workspace.cases.map((c) => `<tr><td><button class="case-open" data-case="${c.id}"><strong>${esc(c.title)}</strong><span class="case-sub">${esc(c.src_ip)} · ${esc(c.domain || c.category)} · ${c.evidence_ids.length} evidence events</span></button></td><td>${pill(c.status)}</td><td><div class="report-actions">${reportLinks(c)}</div></td></tr>`).join("")}</tbody></table></div>${state.workspace.cases.length ? "" : empty("No cases to report", "Import network evidence to start an investigation.")}</section><div class="callout" style="margin-top:21px">${icon("info")}Open an HTML report and use your browser’s Print command to save a PDF. Reports include the source hash, rule version, intelligence context, notes, and visibility limitations.</div>`;
  $("#report-language").addEventListener("change", (e) => {
    state.language = e.target.value;
    renderReports();
  });
}

function openModal(content) {
  previousFocus = document.activeElement;
  $("#modal-root").innerHTML =
    `<div class="overlay"><section class="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title">${content}</section></div>`;
  $(".modal .icon-button")?.focus();
}
function closeModal() {
  $("#modal-root").innerHTML = "";
  previousFocus?.focus();
}

async function labModal() {
  const labs = await api("/api/labs");
  openModal(
    `<div class="modal-head"><h2 id="modal-title">Investigation labs</h2><button class="icon-button" data-action="close-modal" aria-label="Close dialog">${icon("close")}</button></div><div class="modal-body"><p>Explore reproducible traffic at different levels. Every capture is simulated, and your existing notes and investigations are preserved.</p><div class="lab-catalog">${labs.map((lab) => `<article class="lab-card"><div class="section-top"><h3>${esc(lab.title)}</h3><span class="tag muted">${esc(lab.level)}</span></div><p>${esc(lab.description)}</p><div class="chip-list">${lab.topics.map((t) => `<span class="chip">${esc(t)}</span>`).join("")}</div><div class="lab-footer"><span>${fmt(lab.packets)} packets · ${lab.expected_findings} expected findings</span><button class="button primary" data-action="open-lab" data-lab="${esc(lab.id)}">Open lab</button></div></article>`).join("")}</div><div class="callout" style="margin-top:18px">Expected findings are observations to investigate, not confirmed infections. Start with Municipal office, then try Evidence under uncertainty.</div></div>`,
  );
}
function importModal(intelligence = false) {
  openModal(
    `<div class="modal-head"><h2 id="modal-title">${intelligence ? "Import domain indicators" : "Import network evidence"}</h2><button class="icon-button" data-action="close-modal" aria-label="Close dialog">${icon("close")}</button></div><div class="modal-body"><p>${intelligence ? "Add a text list of domains or a JSON snapshot. Existing cases keep the intelligence they were analyzed with." : "Create a reproducible investigation from a packet capture or network log. The original file is retained locally."}</p><form id="import-form">${intelligence ? "" : `<div class="field"><label for="import-format">Evidence format</label><select id="import-format"><option value="pcap">Classic Ethernet PCAP</option><option value="zeek">Zeek JSON lines · conn.log / dns.log</option><option value="netguard">NetGuard flow JSON lines</option></select><small>PCAPNG must first be converted to classic PCAP.</small></div>`}<label class="file-area">${icon("upload")}<strong id="file-label">Choose a file to import</strong><small>${intelligence ? "Domain text list or snapshot JSON" : "PCAP or UTF-8 JSON-lines log"} · maximum 20 MB</small><input type="file" id="import-file" required aria-label="Choose file to import" accept="${intelligence ? ".txt,.json" : ".pcap,.cap,.log,.jsonl,.json"}"></label><div class="field"><label for="import-name">${intelligence ? "Source label" : "Dataset name"}</label><input id="import-name" maxlength="160" required placeholder="${intelligence ? "Internal threat-intelligence export" : "Office network · 26 Nov"}"></div>${intelligence ? "" : `<div class="field"><label for="import-snapshot">Intelligence snapshot</label><select id="import-snapshot" required>${state.snapshots.map((s) => `<option value="${s.id}" ${s.id === state.workspace?.snapshot_id ? "selected" : ""}>${esc(s.source)} · ${date(s.fetched_at)}</option>`).join("")}</select><small>${state.snapshots.length ? "Matches using newer intelligence are labeled as retrospective." : "Import a domain-indicator list in Intelligence before importing evidence."}</small></div>`}<div id="import-error"></div><div class="modal-actions"><button class="button" type="button" data-action="close-modal">Cancel</button><button class="button primary" type="submit" ${!intelligence && !state.snapshots.length ? "disabled" : ""}>${icon("upload")}${intelligence ? "Save snapshot" : "Analyze evidence"}</button></div></form></div>`,
  );
  $("#import-file").addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (!file) return;
    $("#file-label").textContent = file.name;
    if (!$("#import-name").value)
      $("#import-name").value = file.name.replace(/\.[^.]+$/, "");
    if (
      !intelligence &&
      $("#import-format").value === "pcap" &&
      /\.(jsonl|log|json)$/i.test(file.name)
    )
      $("#import-format").value = "zeek";
  });
  $("#import-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = $("#import-file").files[0];
    if (!file) return;
    const button = e.submitter;
    button.disabled = true;
    button.innerHTML = `<span class="loader" style="width:15px;height:15px"></span>${intelligence ? "Saving snapshot…" : "Analyzing evidence…"}`;
    try {
      if (file.size > 20 * 1024 * 1024)
        throw new Error("Choose a file smaller than 20 MiB.");
      const query = new URLSearchParams({ name: $("#import-name").value });
      if (!intelligence) {
        query.set("format", $("#import-format").value);
        query.set("snapshot_id", $("#import-snapshot").value);
      }
      const result = await api(
        (intelligence ? "/api/intelligence/import" : "/api/import") +
          "?" +
          query,
        {
          method: "POST",
          body: await file.arrayBuffer(),
          headers: { "Content-Type": "application/octet-stream" },
        },
      );
      closeModal();
      await loadRuns(intelligence ? undefined : result.id);
      if (intelligence) navigate("intelligence");
      else navigate("inbox");
      notify(
        intelligence
          ? `${fmt(result.domain_count)} indicators saved in an immutable snapshot.`
          : result.duplicate
            ? "This source and snapshot were already analyzed. Your existing notes were preserved."
            : "Evidence imported. Investigation findings are ready.",
      );
    } catch (error) {
      $("#import-error").innerHTML =
        `<div class="inline-error">${esc(error.message)}</div>`;
      button.disabled = false;
      button.textContent = intelligence ? "Save snapshot" : "Analyze evidence";
    }
  });
}

function drawerBody(event) {
  if (state.drawerTab === "json")
    return `<h3>Original normalized event</h3><pre>${esc(JSON.stringify(event, null, 2))}</pre>`;
  if (state.drawerTab === "hex") {
    if (!event.raw_hex)
      return '<div class="callout">Packet bytes are unavailable for imported logs. The original structured event remains available in Raw JSON.</div>';
    const raw = event.raw_hex.match(/.{1,2}/g) || [];
    const lines = [];
    for (let i = 0; i < raw.length; i += 16) {
      const slice = raw.slice(i, i + 16);
      lines.push(
        i.toString(16).padStart(4, "0") +
          "  " +
          slice.join(" ").padEnd(48) +
          " " +
          slice
            .map((h) => {
              const n = parseInt(h, 16);
              return n >= 32 && n <= 126 ? String.fromCharCode(n) : ".";
            })
            .join(""),
      );
    }
    return `<h3>Captured bytes · first ${raw.length} bytes</h3><pre>${esc(lines.join("\n"))}</pre><p class="muted" style="font-size:12px">Download the evidence packet to inspect the complete captured frame in Wireshark.</p>`;
  }
  let fields = [
    [
      "Time",
      event.timestamp_known === false
        ? "Unknown · source has no wall-clock timestamp"
        : fullDate(event.timestamp),
    ],
    ["Event type", event.kind],
    ["Source", `${event.src_ip}:${event.src_port}`],
    ["Destination", `${event.dst_ip}:${event.dst_port}`],
    ["Protocol", event.protocol],
    ["Observed bytes", bytes(event.bytes)],
    [
      "Packet reference",
      event.packet_number
        ? `#${event.packet_number} · offset ${event.record_offset}`
        : "Log record · packet bytes unavailable",
    ],
  ];
  if (event.domain) fields.push(["Domain", event.domain]);
  if (event.dns)
    fields.push(
      [
        "DNS result",
        event.dns.response ? `Response · RCODE ${event.dns.rcode}` : "Query",
      ],
      ["Transaction", event.dns.transaction],
    );
  if (event.tcp_flags !== undefined)
    fields.push(
      ["TCP flags", "0x" + event.tcp_flags.toString(16).padStart(2, "0")],
      ["Sequence", event.seq],
      ["Acknowledgment", event.ack_number],
    );
  return `<h3>Decoded observation</h3><dl class="definition-list">${fields.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>${event.dns?.answers.length ? `<h3>DNS answer records</h3><ul class="evidence-list">${event.dns.answers.map((a) => `<li class="note"><span class="mono">${esc(a.value)}</span><span class="note-time">Owner: ${esc(a.name)} · TTL ${a.ttl}s</span></li>`).join("")}</ul>` : ""}<h3>Source reference</h3><p class="mono break muted">${esc(event.id)}</p><div class="callout" style="margin-top:18px">Evidence is retained as captured or imported. This view does not decrypt traffic or attribute activity to a user.</div>`;
}
async function openEvidence(id) {
  const event = await api("/api/events/" + encodeURIComponent(id));
  previousFocus = document.activeElement;
  state.drawer = event;
  state.drawerTab = "decoded";
  $("#drawer-root").innerHTML =
    `<div class="drawer-overlay"><section class="drawer" role="dialog" aria-modal="true" aria-labelledby="drawer-title"><div class="modal-head"><div><div class="drawer-eyebrow">EVIDENCE INSPECTOR</div><h2 id="drawer-title">${event.packet_number ? "Packet #" + event.packet_number : "Network observation"}</h2></div><button class="icon-button" data-action="close-drawer" aria-label="Close evidence inspector">${icon("close")}</button></div><div class="drawer-body"><p class="prose">${esc(event.summary)}</p><div class="drawer-tabs" role="tablist">${[
      ["decoded", "Decoded event"],
      ["json", "Raw JSON"],
      ["hex", "Packet bytes"],
    ]
      .map(
        ([v, label]) =>
          `<button class="drawer-tab ${v === "decoded" ? "active" : ""}" role="tab" aria-selected="${v === "decoded"}" data-tab="${v}">${label}</button>`,
      )
      .join(
        "",
      )}</div><div id="drawer-content">${drawerBody(event)}</div></div><div class="drawer-bottom"><button class="button" data-action="close-drawer">Close inspector</button>${event.packet_number ? `<a class="button primary" href="/api/events/${encodeURIComponent(event.id)}/packet">${icon("download")}Download packet</a>` : ""}</div></section></div>`;
  $(".drawer .icon-button").focus();
}
function closeDrawer() {
  $("#drawer-root").innerHTML = "";
  state.drawer = null;
  previousFocus?.focus();
}

document.addEventListener("click", async (e) => {
  const event = e.target.closest("[data-event]"),
    caseButton = e.target.closest("[data-case]"),
    device = e.target.closest("[data-device]"),
    action = e.target.closest("[data-action]"),
    tab = e.target.closest("[data-tab]");
  try {
    if (event) {
      await openEvidence(event.dataset.event);
      return;
    }
    if (caseButton) {
      navigate("case", caseButton.dataset.case);
      return;
    }
    if (device) {
      navigate("device", device.dataset.device);
      return;
    }
    if (tab) {
      state.drawerTab = tab.dataset.tab;
      document.querySelectorAll("[data-tab]").forEach((t) => {
        t.classList.toggle("active", t === tab);
        t.setAttribute("aria-selected", String(t === tab));
      });
      $("#drawer-content").innerHTML = drawerBody(state.drawer);
      return;
    }
    if (!action) return;
    const value = action.dataset.action;
    if (value === "nav") {
      navigate(action.dataset.view);
      return;
    }
    if (["inbox", "devices", "evidence", "intelligence"].includes(value)) {
      if (value === "evidence") {
        state.eventQuery = "";
        state.offset = 0;
      }
      navigate(value);
      return;
    }
    if (value === "import") {
      importModal();
      return;
    }
    if (value === "import-intel") {
      importModal(true);
      return;
    }
    if (value === "close-modal") {
      closeModal();
      return;
    }
    if (value === "close-drawer") {
      closeDrawer();
      return;
    }
    if (value === "demo") {
      await labModal();
      return;
    }
    if (value === "open-lab") {
      action.disabled = true;
      try {
        const run = await api(
          "/api/demo?scenario=" + encodeURIComponent(action.dataset.lab),
          { method: "POST" },
        );
        closeModal();
        await loadRuns(run.id);
        state.query = "";
        state.status = "all";
        state.severity = "all";
        navigate("inbox");
        notify(
          "Demonstration dataset opened. Existing investigations are preserved.",
        );
      } finally {
        action.disabled = false;
      }
      return;
    }
    if (value === "open-cases") {
      state.casePage = 0;
      state.status = "active";
      state.query = "";
      state.severity = "all";
      renderInbox();
      return;
    }
    if (value === "blocked-cases") {
      state.casePage = 0;
      state.query = "blocked";
      state.status = "all";
      state.severity = "all";
      renderInbox();
      return;
    }
    if (value === "search-ip") {
      state.eventQuery = action.dataset.ip;
      state.kind = "";
      state.offset = 0;
      navigate("evidence");
      return;
    }
    if (value === "previous" || value === "next") {
      state.offset = Math.max(
        0,
        state.offset + (value === "next" ? 100 : -100),
      );
      await loadEvidence();
      return;
    }
    if (value === "case-previous" || value === "case-next") {
      state.casePage = Math.max(
        0,
        state.casePage + (value === "case-next" ? 1 : -1),
      );
      refreshCaseTable();
      return;
    }
    if (value === "refresh-cert") {
      action.disabled = true;
      const original = action.innerHTML;
      action.innerHTML = icon("refresh") + "Fetching public list…";
      try {
        const result = await api("/api/intelligence/refresh-cert", {
          method: "POST",
        });
        await loadRuns();
        await renderIntelligence();
        $("#snapshot-select").value = result.id;
        await loadSnapshot(result.id);
        notify(
          `${fmt(result.domain_count)} public domain indicators saved. Existing analyses are unchanged.`,
        );
      } finally {
        action.disabled = false;
        action.innerHTML = original;
      }
      return;
    }
    if (value === "about")
      openModal(
        `<div class="modal-head"><h2 id="modal-title">About NetGuard Triage</h2><button class="icon-button" data-action="close-modal" aria-label="Close dialog">${icon("close")}</button></div><div class="modal-body prose"><p><strong>A local investigation workspace.</strong> Import network evidence, inspect domain-intelligence matches, document your findings, and export a report.</p><p>Imports, snapshots, notes, and status changes are stored in a local SQLite database. Original files are retained with SHA-256 fingerprints. Re-importing a file with the same snapshot preserves your existing case work.</p><p>The included municipal-office lab is simulated. Its .test domains are demonstration indicators, not entries attributed to CERT Polska.</p><p>This release analyzes offline evidence. It does not capture live traffic, block hosts, decrypt HTTPS, or prove that a device is infected.</p><p>Independent portfolio project. No affiliation with or endorsement by NASK or CERT Polska.</p><button class="button full" data-action="close-modal">Return to workspace</button></div>`,
      );
  } catch (error) {
    notify(error.message, true);
  }
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    if (state.drawer) closeDrawer();
    else if ($("#modal-root").children.length) closeModal();
    else $(".sidebar").classList.remove("visible");
  }
  if (e.key === "Tab") {
    const dialog = $(".drawer") || $(".modal");
    if (!dialog) return;
    const focusable = [
      ...dialog.querySelectorAll(
        "button:not(:disabled),a[href],input:not(:disabled),select:not(:disabled),textarea:not(:disabled)",
      ),
    ].filter((el) => el.getClientRects().length);
    const first = focusable[0],
      last = focusable[focusable.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last?.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first?.focus();
    }
  }
});
$("#run-select").addEventListener("change", async (e) => {
  try {
    if (!(await loadWorkspace(e.target.value))) return;
    state.offset = 0;
    state.query = "";
    state.eventQuery = "";
    state.kind = "";
    state.status = "all";
    state.severity = "all";
    navigate("inbox");
  } catch (error) {
    notify(error.message, true);
  }
});
$("#global-search").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    if (["honeypot", "session"].includes(state.view)) {
      hpState.query = e.target.value;
      hpState.offset = 0;
      navigate("honeypot");
      return;
    }
    state.eventQuery = e.target.value;
    state.offset = 0;
    navigate("evidence");
  }
});
$("#menu-toggle").innerHTML = icon("menu");
$("#menu-toggle").addEventListener("click", () =>
  $(".sidebar").classList.toggle("visible"),
);
$("#brand-mark").innerHTML = icon("shield");
$("#local-icon").innerHTML = icon("lock");
$("#search-icon").innerHTML = icon("search");
$("#import-button").innerHTML = icon("plus") + "Import evidence";
window.addEventListener("hashchange", route);
(async () => {
  try {
    const session = await api("/api/session");
    state.token = session.token;
    $("#version").textContent = session.version;
    await loadRuns();
    await route();
  } catch (error) {
    main.innerHTML =
      header("Workspace unavailable", error.message) +
      `<div class="callout">Start the application using Start-NetGuard.cmd or python run_triage.py, then reload this page.</div>`;
  }
})();
