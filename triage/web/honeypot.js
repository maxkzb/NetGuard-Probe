"use strict";

const hpState = {
  query: "",
  outcome: "",
  severity: "",
  offset: 0,
  request: 0,
  sessionRequest: 0,
  session: null,
  eventOffset: 0,
  language: "en",
};
const hpLabels = {
  connection_only: "Connection only",
  failed_login: "Rejected login",
  credential_guessing: "Repeated login attempts",
  authenticated: "Authentication accepted",
  shell_activity: "Commands submitted",
  info: "Informational",
};
Object.assign(labels, hpLabels);

async function hpOverview() {
  main.innerHTML =
    header(
      "Honeypot sessions",
      "Understand what happened, inspect the original events, and record your decision.",
      `<button class="button" data-action="hp-source">${icon("link")}Connect log source</button><button class="button primary" data-action="hp-refresh">${icon("refresh")}Refresh</button>`,
      "LIVE LOG COLLECTION",
    ) +
    `<p id="hp-connection" class="hp-limit" role="status">Connecting to the local collector…</p><div id="hp-metrics" class="stats"></div><section class="panel hp-sources"><div class="panel-head"><div><h2>Log sources</h2><p>Local Cowrie JSON logs · collected every second</p></div><span class="tag muted">NO AUTOMATIC ENFORCEMENT</span></div><div id="hp-sources"></div></section>` +
    `<div class="section-top"><div><h2>Session queue <span id="hp-count" class="count-badge">0</span></h2><p>Events are grouped by source, sensor and session. Priorities are review leads.</p></div><div class="toolbar"><label class="filter-search">${icon("search")}<input id="hp-search" type="search" aria-label="Search honeypot sessions" placeholder="Source IP, user, sensor or session" value="${esc(hpState.query)}"></label><select id="hp-outcome" aria-label="Filter session outcome"><option value="">All outcomes</option>${Object.entries(
      hpLabels,
    )
      .filter(([k]) => k !== "info")
      .map(
        ([k, v]) =>
          `<option value="${k}" ${hpState.outcome === k ? "selected" : ""}>${v}</option>`,
      )
      .join(
        "",
      )}</select><select id="hp-severity" aria-label="Filter session priority">${[
      ["", "All priorities"],
      ["high", "High"],
      ["medium", "Medium"],
      ["low", "Low"],
      ["info", "Informational"],
    ]
      .map(
        ([k, v]) =>
          `<option value="${k}" ${hpState.severity === k ? "selected" : ""}>${v}</option>`,
      )
      .join(
        "",
      )}</select></div></div><section class="panel" id="hp-sessions"><div class="empty">Loading sessions…</div></section><p class="hp-limit">Collector findings concern interaction with a honeypot. They do not establish compromise of a production system.</p>`;
  $("#dataset-footnote").textContent =
    "Cowrie JSONL · original event provenance";
  $("#hp-search").addEventListener("input", (e) => {
    hpState.query = e.target.value;
    hpState.offset = 0;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(
      () => hpRefresh().catch((e) => notify(e.message, true)),
      200,
    );
  });
  for (const [selector, key] of [
    ["#hp-outcome", "outcome"],
    ["#hp-severity", "severity"],
  ]) {
    $(selector).addEventListener("change", (e) => {
      hpState[key] = e.target.value;
      hpState.offset = 0;
      hpRefresh().catch((e) => notify(e.message, true));
    });
  }
  await hpRefresh();
}

async function hpRefresh() {
  const ticket = ++hpState.request;
  const result = await api(
    "/api/honeypot?" +
      new URLSearchParams({
        q: hpState.query,
        outcome: hpState.outcome,
        severity: hpState.severity,
        offset: hpState.offset,
        limit: 50,
      }),
  );
  if (
    state.view !== "honeypot" ||
    ticket !== hpState.request ||
    !$("#hp-metrics")
  )
    return;
  $("#hp-connection").textContent =
    "Connected · Updated " +
    time(new Date()) +
    " UTC · View refreshes every 3 seconds";
  const m = result.metrics;
  $("#hp-metrics").innerHTML = [
    ["Observed sessions", m.sessions, "All collected sessions", "network"],
    [
      "Sessions to review",
      m.findings,
      "Medium or high priority observations",
      "alert",
    ],
    ["Original events", m.events, "Raw bytes retained locally", "evidence"],
    [
      "Connection only",
      m.connection_only,
      "No authentication recorded",
      "link",
    ],
  ]
    .map(
      ([title, n, foot, symbol]) =>
        `<div class="stat"><div class="stat-head"><span>${title}</span><span class="stat-icon">${icon(symbol)}</span></div><div class="stat-value">${fmt(n)}</div><div class="stat-foot">${foot}</div></div>`,
    )
    .join("");
  $("#hp-count").textContent = fmt(result.total);
  $("#hp-sources").innerHTML = result.sources.length
    ? result.sources
        .map(
          (s) =>
            `<div class="hp-source-row"><div><strong>${esc(s.name)}</strong>${s.lab ? '<span class="tag muted">CONTROLLED LAB</span>' : ""}<p class="mono break">${esc(s.path)}</p><small>Last check: ${s.last_poll ? fullDate(s.last_poll) : "Not checked yet"} · Last event collected: ${s.last_event ? fullDate(s.last_event) : "Waiting"}</small>${s.error ? `<p class="hp-source-error">${esc(s.error)}</p>` : ""}${s.rotations ? `<p class="hp-source-error">${s.rotations} rotation/rewrite(s) detected. Unread records in replaced files may be outside coverage.</p>` : ""}</div><div class="hp-source-actions">${pill(s.enabled ? (s.state === "following" ? "blocked" : "low") : "info", s.enabled ? s.state : "Paused")}<button class="button small" data-action="hp-toggle" data-source="${s.id}" data-enabled="${s.enabled ? "false" : "true"}">${s.enabled ? "Pause" : "Resume"}</button>${s.rejected ? `<button class="button small" data-action="hp-rejections" data-source="${s.id}">${fmt(s.rejected)} rejected records</button>` : ""}<small>${fmt(s.ignored)} non-session events ignored</small></div></div>`,
        )
        .join("")
    : empty(
        "Connect your first sensor",
        "Follow a local Cowrie JSON log or import an existing log. No synthetic data is loaded automatically.",
        '<button class="button primary" data-action="hp-source">Connect log source</button>',
      );
  $("#hp-sessions").innerHTML = result.sessions.length
    ? `<div class="table-wrap"><table aria-label="Honeypot sessions"><thead><tr><th>Session & source</th><th>Observed behavior</th><th>Priority</th><th>Events</th><th>Status</th><th>Last seen · UTC</th></tr></thead><tbody>${result.sessions.map((s) => `<tr><td><button class="case-open" data-action="hp-session" data-id="${s.id}"><strong class="mono">${esc(s.src_ip || "Unknown source")}</strong><small>${esc(s.sensor)} · ${esc(s.session)}</small></button>${s.lab ? '<span class="tag muted">CONTROLLED LAB</span>' : ""}</td><td>${pill(s.severity, hpLabels[s.outcome])}<small class="hp-cell-detail">${s.failures} rejected · ${s.accepted} accepted · ${s.commands} commands</small></td><td>${pill(s.severity, s.severity)}</td><td>${fmt(s.event_count)}</td><td>${pill(s.status)}</td><td class="mono">${time(s.last_seen)}<small class="hp-cell-detail">${date(s.last_seen)}</small></td></tr>`).join("")}</tbody></table></div><div class="pagination"><span>Showing ${hpState.offset + 1}–${hpState.offset + result.sessions.length} of ${fmt(result.total)} sessions</span><div class="actions"><button class="button small" data-action="hp-previous" ${hpState.offset === 0 ? "disabled" : ""}>Previous sessions</button><button class="button small" data-action="hp-next" ${hpState.offset + result.sessions.length >= result.total ? "disabled" : ""}>Next sessions</button></div></div>`
    : empty(
        result.metrics.sessions
          ? "No matching sessions"
          : "Waiting for the first real event",
        result.metrics.sessions
          ? "Change the search or outcome filters."
          : "Connect a Cowrie log, or start the controlled SSH laboratory using Start-Honeypot-Lab.cmd. The collector will pick up complete records automatically.",
      );
}

async function hpSession(id) {
  const ticket = ++hpState.sessionRequest;
  const s = await api(
    `/api/honeypot/sessions/${encodeURIComponent(id)}?offset=${hpState.eventOffset}&limit=100`,
  );
  if (state.view !== "session" || ticket !== hpState.sessionRequest) return;
  hpState.session = s;
  main.innerHTML =
    `<button class="back-link" data-action="hp-home">${icon("back")}Honeypot sessions</button>` +
    `<section class="panel case-header ${esc(s.severity)}"><div class="case-tags">${pill(s.severity, s.severity.toUpperCase() + " PRIORITY")}${pill(s.status)}${s.lab ? '<span class="tag muted">CONTROLLED LABORATORY</span>' : ""}</div><h1>${esc(hpLabels[s.outcome])}</h1><p>${esc(s.explanation)}</p><div class="case-meta"><span>${icon("devices")}${esc(s.src_ip || "Unknown source")}</span><span>${icon("clock")}${fullDate(s.first_seen)}</span><span>${icon("evidence")}${fmt(s.event_count)} source events</span></div></section>` +
    `<div class="detail-grid"><div class="stack"><section class="panel"><div class="panel-head"><div><h2>Session evidence</h2><p>Every observation links to its exact original JSON record.</p></div><button class="button small" data-action="hp-reload">${icon("refresh")}Refresh session</button></div><div class="panel-content"><div class="hp-session-counts"><span><b>${s.failures}</b> rejected logins</span><span><b>${s.accepted}</b> accepted logins</span><span><b>${s.commands}</b> submitted commands</span></div><ul class="evidence-list">${s.events.map((e) => `<li class="evidence-item"><button class="evidence-row" data-action="hp-event" data-id="${e.id}"><span class="event-symbol">${icon(e.eventid === "cowrie.command.input" ? "notes" : "network")}</span><span class="event-description"><strong>${esc(e.summary)}</strong><small>${esc(e.eventid)} · file byte ${e.byte_offset}</small></span><span class="event-clock">${time(e.timestamp)}</span>${icon("inspect")}</button></li>`).join("")}</ul><div class="pagination"><span>${s.offset + 1}–${s.offset + s.events.length} / ${fmt(s.event_count)} events</span><div class="actions"><button class="button small" data-action="hp-event-previous" ${s.offset === 0 ? "disabled" : ""}>Earlier events</button><button class="button small" data-action="hp-event-next" ${s.offset + s.events.length >= s.event_count ? "disabled" : ""}>Later events</button></div></div><div class="callout">${icon("info")}Recorded command input is evidence of what was submitted to the honeypot. It does not establish successful execution on a real system.</div></div></section>` +
    `<section class="panel"><div class="panel-head"><h2>Analyst notes</h2><span class="subtle">Stored locally</span></div><div class="panel-content">${s.notes.map((n) => `<div class="note"><time class="note-time">LOCAL ANALYST · ${fullDate(n.created_at)}</time>${esc(n.text)}</div>`).join("") || '<p class="muted">No notes yet. Record the evidence and remaining uncertainty.</p>'}<form id="hp-note" class="note-editor"><label class="section-label" for="hp-note-text">Add a session note</label><textarea id="hp-note-text" maxlength="5000" required placeholder="What did you verify? Which original event supports it?"></textarea><button class="button primary" type="submit">Save session note</button></form></div></section></div>` +
    `<div class="stack"><section class="panel"><div class="panel-head"><h2>Investigation</h2></div><div class="panel-content"><form id="hp-status" class="status-form"><label class="sr-only" for="hp-status-value">Session status</label><select id="hp-status-value">${["open", "investigating", "resolved", "dismissed"].map((v) => `<option value="${v}" ${v === s.status ? "selected" : ""}>${labels[v]}</option>`).join("")}</select><button class="button" type="submit">Save status</button></form><dl class="definition-list small"><dt>Sensor</dt><dd>${esc(s.sensor)}</dd><dt>Source</dt><dd>${esc(s.source_name)}</dd><dt>Original session</dt><dd class="mono break">${esc(s.session)}</dd><dt>Destination</dt><dd>${esc(s.dst_ip)}:${s.dst_port}</dd><dt>Users observed</dt><dd class="break">${s.users.map(esc).join(", ") || "None"}</dd><dt>Connection closed</dt><dd>${s.closed ? "Close event recorded" : "Close event not recorded"}</dd><dt>Rule version</dt><dd>${esc(s.rule_version)}</dd></dl></div></section>` +
    `<section class="panel"><div class="panel-head"><h2>Reports & original logs</h2></div><div class="panel-content"><label class="section-label" for="hp-language">Session report language</label><select id="hp-language"><option value="en" ${hpState.language === "en" ? "selected" : ""}>English report</option><option value="pl" ${hpState.language === "pl" ? "selected" : ""}>Polski raport</option></select><div class="report-actions" id="hp-report-links">${hpReportLinks(s.id)}</div><p class="muted hp-limit">Original JSONL exports retain the sensor's exact records and may contain submitted credentials.</p></div></section>` +
    `<section class="panel"><div class="panel-head"><h2>Recommended verification</h2></div><div class="panel-content"><p>${esc(s.recommendation)}</p></div></section><section class="panel"><div class="panel-head"><h2>Analyst activity</h2></div><div class="panel-content"><ul class="audit">${s.audit.map((a) => `<li>${esc(a.action)}<time>${fullDate(a.created_at)}</time></li>`).join("") || "<li>No analyst changes yet.</li>"}</ul></div></section></div></div>`;
  $("#hp-note").addEventListener("submit", async (e) => {
    e.preventDefault();
    e.submitter.disabled = true;
    try {
      await api(`/api/honeypot/sessions/${s.id}/notes`, {
        method: "POST",
        json: { text: $("#hp-note-text").value },
      });
      await hpSession(s.id);
      notify("Session note saved.");
    } catch (error) {
      notify(error.message, true);
      e.submitter.disabled = false;
    }
  });
  $("#hp-status").addEventListener("submit", async (e) => {
    e.preventDefault();
    e.submitter.disabled = true;
    try {
      await api(`/api/honeypot/sessions/${s.id}`, {
        method: "PATCH",
        json: { status: $("#hp-status-value").value, version: s.version },
      });
      await hpSession(s.id);
      notify("Session status saved.");
    } catch (error) {
      notify(error.message, true);
      e.submitter.disabled = false;
    }
  });
  $("#hp-language").addEventListener("change", (e) => {
    hpState.language = e.target.value;
    $("#hp-report-links").innerHTML = hpReportLinks(s.id);
  });
}

function hpReportLinks(id) {
  return [
    ["html", "View session report"],
    ["json", "JSON report"],
    ["md", "Markdown"],
    ["jsonl", "Original JSONL"],
  ]
    .map(
      ([format, label]) =>
        `<a class="button small" href="/api/honeypot/sessions/${id}/report?lang=${hpState.language}&format=${format}" ${format === "html" ? 'target="_blank" rel="noopener"' : ""}>${icon("download")}${label}</a>`,
    )
    .join("");
}

function hpSourceModal() {
  openModal(
    `<div class="modal-head"><h2 id="modal-title">Connect a Cowrie log source</h2><button class="icon-button" data-action="close-modal" aria-label="Close dialog">${icon("close")}</button></div><div class="modal-body"><p>Select the path on this computer where your sensor writes Cowrie JSONL events. New complete records appear automatically; existing records are read from the beginning once.</p><form id="hp-source-form"><div class="field"><label for="hp-source-name">Source name</label><input id="hp-source-name" required maxlength="160" placeholder="Office SSH honeypot"></div><div class="field"><label for="hp-source-path">Absolute path to Cowrie JSON log</label><input id="hp-source-path" required placeholder="C:\\sensors\\cowrie.json"><small>A missing file is shown as waiting. Pausing preserves the collection checkpoint.</small></div><label class="hp-checkbox"><input type="checkbox" id="hp-source-lab">This source belongs to a controlled laboratory</label><div class="modal-actions"><button class="button primary" type="submit">Connect and follow log</button></div></form></div>`,
  );
  $("#hp-source-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    e.submitter.disabled = true;
    try {
      await api("/api/honeypot/sources", {
        method: "POST",
        json: {
          name: $("#hp-source-name").value,
          path: $("#hp-source-path").value,
          lab: $("#hp-source-lab").checked,
        },
      });
      closeModal();
      navigate("honeypot");
      notify("Log source connected.");
    } catch (error) {
      notify(error.message, true);
      e.submitter.disabled = false;
    }
  });
}

function hpImportModal() {
  openModal(
    `<div class="modal-head"><h2 id="modal-title">Import a Cowrie JSON log</h2><button class="icon-button" data-action="close-modal" aria-label="Close dialog">${icon("close")}</button></div><div class="modal-body"><p>Analyze existing session logs without Wireshark or an intelligence snapshot. Use Connect log source for continuous collection.</p><form id="hp-import-form"><div class="field"><label for="hp-import-file">Cowrie JSONL file · maximum 20 MiB</label><input id="hp-import-file" type="file" accept=".json,.jsonl,.log" required></div><div class="field"><label for="hp-import-name">Log source name</label><input id="hp-import-name" required maxlength="160" placeholder="Cowrie export"></div><div class="modal-actions"><button class="button primary" type="submit">Import session evidence</button></div></form></div>`,
  );
  $("#hp-import-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    e.submitter.disabled = true;
    try {
      const file = $("#hp-import-file").files[0];
      if (!file || file.size > 20 * 1024 * 1024)
        throw new Error("Choose a Cowrie JSONL file up to 20 MiB.");
      await api(
        "/api/honeypot/import?" +
          new URLSearchParams({ name: $("#hp-import-name").value }),
        { method: "POST", body: await file.arrayBuffer() },
      );
      closeModal();
      navigate("honeypot");
      notify("Log imported. The collector is analyzing its records.");
    } catch (error) {
      notify(error.message, true);
      e.submitter.disabled = false;
    }
  });
}

document.addEventListener("click", async (e) => {
  const action = e.target.closest('[data-action^="hp-"]');
  if (!action) return;
  const value = action.dataset.action;
  try {
    if (value === "hp-source") hpSourceModal();
    else if (value === "hp-import") hpImportModal();
    else if (value === "hp-refresh") await hpRefresh();
    else if (value === "hp-home") {
      hpState.eventOffset = 0;
      navigate("honeypot");
    } else if (value === "hp-session") {
      hpState.eventOffset = 0;
      navigate("session", action.dataset.id);
      window.scrollTo({ top: 0 });
    } else if (value === "hp-reload") await hpSession(hpState.session.id);
    else if (value === "hp-next" || value === "hp-previous") {
      hpState.offset = Math.max(
        0,
        hpState.offset + (value === "hp-next" ? 50 : -50),
      );
      await hpRefresh();
    } else if (value === "hp-event-next" || value === "hp-event-previous") {
      hpState.eventOffset = Math.max(
        0,
        hpState.eventOffset + (value === "hp-event-next" ? 100 : -100),
      );
      await hpSession(hpState.session.id);
    } else if (value === "hp-toggle") {
      await api("/api/honeypot/sources/" + action.dataset.source, {
        method: "PATCH",
        json: { enabled: action.dataset.enabled === "true" },
      });
      await hpRefresh();
    } else if (value === "hp-rejections") {
      const items = await api(
        `/api/honeypot/sources/${action.dataset.source}/rejections`,
      );
      openModal(
        `<div class="modal-head"><h2 id="modal-title">Rejected source records</h2><button class="icon-button" data-action="close-modal" aria-label="Close dialog">${icon("close")}</button></div><div class="modal-body"><p>Latest 100 rejected records. Valid records continue to be collected; review these coverage gaps.</p>${items.map((r) => `<div class="note"><b>Byte ${r.byte_offset}, generation ${r.generation}</b><p>${esc(r.reason)}</p><small class="mono break">SHA-256 ${esc(r.sha256)}</small></div>`).join("")}</div>`,
      );
    } else if (value === "hp-event") {
      const record = hpState.session.events.find(
        (item) => item.id === action.dataset.id,
      );
      const raw = await api(`/api/honeypot/events/${action.dataset.id}/raw`);
      openModal(
        `<div class="modal-head"><h2 id="modal-title">Original sensor event</h2><button class="icon-button" data-action="close-modal" aria-label="Close dialog">${icon("close")}</button></div><div class="modal-body"><p>${esc(record.summary)}</p><dl class="definition-list small"><dt>File byte offset</dt><dd>${record.byte_offset}</dd><dt>File generation</dt><dd>${record.generation}</dd><dt>Collected at</dt><dd>${fullDate(record.ingested_at)}</dd><dt>SHA-256 of exact bytes</dt><dd class="mono break">${esc(record.sha256)}</dd></dl><pre class="hp-raw">${esc(JSON.stringify(raw, null, 2))}</pre><a class="button" href="/api/honeypot/events/${record.id}/raw">Download exact original record</a></div>`,
      );
    }
  } catch (error) {
    notify(error.message, true);
  }
});

setInterval(() => {
  if (
    state.view === "honeypot" &&
    !document.hidden &&
    !$("#modal-root").children.length
  )
    hpRefresh().catch(() => {
      if ($("#hp-connection"))
        $("#hp-connection").textContent =
          "Collector connection lost. Showing the last received data; retrying automatically.";
    });
}, 3000);
