"use strict";
const $ = (s) => document.querySelector(s);
const paths = {
  radar: "M12 2a10 10 0 1 0 10 10 M12 6a6 6 0 1 0 6 6 M12 12l8-8 M13 12a1 1 0 1 1-2 0a1 1 0 1 1 2 0",
  user: "M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M4 21a8 7 0 0 1 16 0",
  key: "M13 9a5 5 0 1 1 2 3.9L8 20H4v-4l2-2h3v-3h2l2-2 M17.5 7.5h.1",
  totp: "M12 2 4 5v7q0 6 8 10 8-4 8-10V5Z M9 12h.01 M12 12h.01 M15 12h.01",
  motion: "M2 12h3l3-7 4 14 4-14 3 7h3",
  replay: "M3 10a9 9 0 1 1 2 8 M3 4v6h6 M10 9v6l5-3Z",
  grid: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  file: "M5 3h9l5 5v13H5z M14 3v6h5 M9 13h6 M9 17h4",
  folder: "M2 6a2 2 0 0 1 2-2h5l3 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2z",
  pulse: "M2 12h5l3-9 4 18 3-9h5",
  alert: "M12 3 1.9 20h20.2z M12 9v5 M12 17h.01",
  shield: "M12 2 3.5 5.5v6c0 5 4 8 8.5 10.5 4.5-2.5 8.5-5.5 8.5-10.5v-6z M8.5 12l2.5 2.5 4.5-5",
  history: "M3 11A9 9 0 1 1 5 18 M3 5v6h6 M12 7v5l3.5 2.5",
  log: "M6 5H3v16h18V5h-3 M8 3h8v4H8z M7 12l2 2 3-4 M14 12h3 M7 17h10",
  report: "M4 3v18h17 M9 16v-5 M14 16V6 M19 16V9",
  lock: "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3",
  arrow: "M4 12h16 M14 6l6 6-6 6",
  out: "M10 4H4v16h6 M10 12h11 M16 7l5 5-5 5",
  refresh: "M20 10a8 8 0 0 0-14-4L3 9 M3 4v5h5 M4 14a8 8 0 0 0 14 4l3-3 M21 20v-5h-5",
  scan: "M3 9V4h5 M16 4h5v5 M21 15v5h-5 M8 20H3v-5 M3 12h18",
  menu: "M3 6h18 M3 12h18 M3 18h18",
  close: "M5 5l14 14 M5 19 19 5",
  desktop: "M3 4h18v13H3z M12 17v4 M8 21h8",
  flask: "M9 3h6 M10 3v6L4 19a1.5 1.5 0 0 0 1 2h14a1.5 1.5 0 0 0 1-2L14 9V3 M8 14h8",
  down: "M12 3v12 M7 10l5 5 5-5 M4 16v5h16v-5",
  plus: "M4 12h16 M12 4v16",
  info: "M12 22a10 10 0 1 0 0-20 10 10 0 1 0 0 20 M12 11v5 M12 7h.01",
  next: "M9 6l6 6-6 6",
};
const ico = (k) =>
  '<svg class="ico" aria-hidden="true" viewBox="0 0 24 24"><path d="' + paths[k] + '"/></svg>';
document.querySelectorAll("[data-i]").forEach((a) => (a.innerHTML = ico(a.dataset.i)));
const e = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
const fmt = (s) =>
  String(s ?? "")
    .toLowerCase()
    .replaceAll("_", " ")
    .replace(/^\w/, (c) => c.toUpperCase());
const n = (x) => Number(x).toLocaleString("en-US");
const bytes = (x) =>
  x < 1024 ? x + " B" : x < 1048576 ? (x / 1024).toFixed(1) + " KB" : (x / 1048576).toFixed(1) + " MB";
const mode = (x) => Number(x).toString(8).padStart(4, "0");
const sourceName = (s) => (s === "SIMULATED" ? "Lab example" : "My sandbox");
const colors = {
  RESTRICTED: "#ff7186",
  CONFIDENTIAL: "#ffc071",
  INTERNAL: "#63c7ee",
  PUBLIC: "#51fc7d",
  UNCLASSIFIED: "#9cb4aa",
};
const tones = {
  RESTRICTED: "red",
  CONFIDENTIAL: "gold",
  INTERNAL: "blue",
  PUBLIC: "green",
  HIGH: "gold",
  CRITICAL: "red",
  MEDIUM: "violet",
  LOW: "blue",
  INVESTIGATING: "blue",
  RESOLVED: "green",
  OPEN: "gold",
  CREATED: "green",
  SCANNED: "blue",
  DELETED: "red",
  MODIFIED: "violet",
  SUCCESS: "green",
  DENIED: "red",
  FAILED: "red",
  "NO DRIFT": "green",
  INCOMPLETE: "red",
  REVIEW: "gold",
};
const tag = (t) => '<span class="tag ' + (tones[t] || "") + '">' + e(fmt(t)) + "</span>";
const button = (act, label, icon = "", style = "") =>
  '<button type="button" class="' +
  style +
  '" data-action="' +
  act +
  '">' +
  (icon ? ico(icon) : "") +
  e(label) +
  "</button>";
const link = (act, label) =>
  '<button type="button" class="link" data-action="' + act + '">' + e(label) + ico("arrow") + "</button>";
const blocks = {
  home: ["Overview", "grid", "Security overview"],
  live: ["Live monitor", "pulse", "Live monitor"],
  risk: ["Risk center", "radar", "Risk center"],
  health: ["Security health", "pulse", "Security health"],
  coverage: ["Coverage", "shield", "Protection coverage"],
  inbox: ["Review queue", "log", "Review queue"],
  files: ["Files", "folder", "File inventory"],
  activity: ["Activity", "pulse", "File activity"],
  alerts: ["Alerts", "alert", "Alert review"],
  cases: ["Cases", "case", "Incident workspace"],
  signals: ["Signals", "nodes", "Security signals"],
  devices: ["Devices", "desktop", "Devices & media"],
  recovery: ["Recovery", "history", "Recovery baselines"],
  approvals: ["Approvals", "shield", "Transfer approvals"],
  audit: ["Audit log", "log", "Console audit log"],
  reports: ["Reports", "report", "Export reports"],
  settings: ["Settings", "settings", "Console settings"],
};
const filters = {
  files: ["All classes", ...Object.keys(colors)],
  activity: ["All events", "CREATED", "SCANNED", "MODIFIED", "DELETED"],
  alerts: ["All statuses", "OPEN", "INVESTIGATING", "RESOLVED", "DISMISSED"],
  cases: ["All cases", "OPEN", "INVESTIGATING", "RESOLVED", "DISMISSED"],
  audit: ["All results", "SUCCESS", "DENIED", "FAILED"],
};
// Cache the generated markup. Browser serialization changes quotes, tags and whitespace.
let fragments = new WeakMap();
function replaceMarkup(node, html) {
  if (fragments.get(node) === html) return false;
  node.innerHTML = html;
  fragments.set(node, html);
  return true;
}
function setLabel(node, value) {
  if (node.textContent !== value) node.textContent = value;
}
let loading = false;
let page = "home",
  data = null,
  token = sessionStorage.getItem("vsx-session") || "",
  scope = "SANDBOX",
  base = "",
  generation = 0,
  acting = false,
  timer;
function toast(msg, fail = false) {
  clearTimeout(timer);
  $("#toast").textContent = msg;
  $("#toast").hidden = false;
  $("#toast").className = fail ? "failure" : "";
  timer = setTimeout(() => ($("#toast").hidden = true), 4000);
}
function lock(message = "") {
  fragments = new WeakMap();
  loading = false;
  generation++;
  token = "";
  sessionStorage.removeItem("vsx-session");
  data = null;
  $("#details").close();
  $("#account").value = "local-admin";
  $("#loginerr").textContent = message;
  $("#code").value = "";
  $("#otp").value = "";
  $("#console").hidden = true;
  $("#sign").hidden = false;
  for (const s of ["#body", "#device", "#detailin", "#error", "#notice"]) $(s).replaceChildren();
  $("#search").value = "";
  $("#scope").value = scope = "SANDBOX";
  document.body.classList.remove("open-nav");
  page = "home";
  base = "";
  document.dispatchEvent(new Event("vault:locked"));
  $("#code").focus();
}
async function request(url, method = "GET", code = "", raw = false, payload = null) {
  const head = code
    ? { "X-Local-Code": code, "X-Account": $("#account").value.trim(), "X-Totp": $("#otp").value.trim() }
    : token
      ? { Authorization: "Bearer " + token }
      : {};
  const res = await fetch("/api/" + url, {
    method,
    headers: payload === null ? head : { ...head, "Content-Type": "application/json" },
    body: payload === null ? undefined : JSON.stringify(payload),
    cache: "no-store",
    signal: AbortSignal.timeout(45000),
  });
  if (!res.ok) {
    const reason = (await res.json().catch(() => ({}))).detail || "Request failed (" + res.status + ")";
    if (res.status === 401 && !code) lock("Sign in again to continue.");
    throw Error(typeof reason === "string" ? reason : "Request rejected");
  }
  return raw ? res.blob() : res.json();
}
$("#login").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("#loginerr").textContent = "";
  $("#login button").disabled = true;
  try {
    const x = await request("login", "POST", $("#code").value.trim());
    token = x.token;
    sessionStorage.setItem("vsx-session", token);
    $("#code").value = "";
    $("#otp").value = "";
    await load();
  } catch (err) {
    $("#loginerr").textContent = err.message;
  } finally {
    $("#login button").disabled = false;
  }
});
const query = () => "?scope=" + scope + (base ? "&baseline=" + Number(base) : "");
async function load() {
  if (!token) return;
  const g = ++generation;
  loading = true;
  try {
    const x = await request("state" + query());
    if (page === "live" && x.suite.role !== "VIEWER" && g === generation) x.live21 = await request("live");
    if (page === "risk" && x.suite.role !== "VIEWER" && g === generation) {
      x.center20 = await request("risk-center");
    }
    if (g !== generation) return;
    if (!acting && data?.scope === x.scope && x.counts.active > data.counts.active && !$("#details").open) {
      toast("New finding · " + sourceName(x.scope) + " · Open Alerts to review");
    }
    data = x;
    $("#console").hidden = false;
    $("#sign").hidden = true;
    $("#error").hidden = true;
    render();
  } catch (err) {
    if (!token || g !== generation) return;
    $("#error").textContent = "Refresh failed. Displayed data may be stale. " + err.message;
    fragments.delete($("#status"));
    $("#status").textContent = "Disconnected";
    $("#error").hidden = false;
    if (!data) $("#loginerr").textContent = err.message;
  } finally {
    if (g === generation) loading = false;
  }
}
function go(key) {
  if (!blocks[key] || !allowed(key)) return;
  document.body.classList.remove("open-nav");
  if (page === "risk" && key !== "risk") r20 = { tab: "overview", category: "All", demo: null };
  page = key;
  $("#search").value = "";
  $("#narrow").innerHTML = (filters[key] || [])
    .map((s, i) => '<option value="' + (i ? s : "") + '">' + fmt(s) + "</option>")
    .join("");
  if (key === "live") {
    scope = $("#scope").value = "SANDBOX";
    if (data.scope === "SANDBOX") render();
    load();
  } else if (key === "risk") {
    scope = $("#scope").value = "SANDBOX";
    if (!data.center20 && data.scope === "SANDBOX") render();
    load();
  } else if (
    [
      "health",
      "coverage",
      "inbox",
      "recovery",
      "approvals",
      "devices",
      "signals",
      "settings",
      "audit",
    ].includes(key) &&
    scope !== "SANDBOX"
  ) {
    scope = $("#scope").value = "SANDBOX";
    load();
  } else render();
  window.scrollTo(0, 0);
}
function render() {
  if (!data) return;
  if (document.body.dataset.view !== page) document.body.dataset.view = page;
  const d = data,
    m = d.monitor;
  const ok = !m.error && Object.keys(m.issues).length === 0;
  replaceMarkup(
    $("#nav"),
    Object.entries(blocks)
      .filter(([k]) => allowed(k))
      .map(
        ([k, [name, icon]]) =>
          (k === "recovery" ? '<div class="label">Management</div>' : "") +
          '<button data-action="go:' +
          k +
          '" class="' +
          (k === page ? "active" : "") +
          '" ' +
          (k === page ? 'aria-current="page"' : "") +
          ">" +
          ico(icon) +
          name +
          (k === "risk" && !r20.demo && d.suite.response_counts?.pending
            ? '<span class="badge" title="Pending response proposals">' +
              n(d.suite.response_counts.pending) +
              "</span>"
            : "") +
          (k === "inbox" && d.suite.guard.open
            ? '<span class="badge">' + n(d.suite.guard.open) + "</span>"
            : "") +
          (k === "alerts" && d.counts.active ? '<span class="badge">' + n(d.counts.active) + "</span>" : "") +
          "</button>",
      )
      .join(""),
  );
  replaceMarkup(
    $("#device"),
    '<span class="label">Local endpoint</span><div class="host">' +
      ico("desktop") +
      "<b>" +
      e(d.device.hostname) +
      "</b></div><p>" +
      e(d.device.operating_system) +
      "</p>",
  );
  replaceMarkup($("#status"), '<span class="dot"></span>' + (ok ? "Watching" : "Review scan"));
  $("#status").classList.toggle("check-status", !ok);
  const scanLabel = m.mode + " · " + m.last_scan + " UTC";
  if ($("#status").title !== scanLabel) $("#status").title = scanLabel;
  $("#scope").hidden = [
    "live",
    "risk",
    "health",
    "coverage",
    "inbox",
    "audit",
    "recovery",
    "approvals",
    "settings",
    "signals",
    "devices",
  ].includes(page);
  setLabel($("#location"), blocks[page][0]);
  setLabel($("#title"), blocks[page][2]);
  const subs = {
    live: "My sandbox · Actual observations and local checks · Tables in UTC",
    risk: r20.demo
      ? "Training mode · isolated synthetic activity"
      : "My sandbox · file exposure, behaviour and approved responses",
    health: "Local monitor, file protection and account checks. Review priority items first.",
    coverage:
      "Current files under sandbox/protected. Verification checks each encrypted version against its SHA-256 hash.",
    inbox: "Latest 100 review items, active first. File alerts and cases keep their own timelines.",
    cases:
      "Related findings grouped by file or fingerprint within 30 minutes. The latest 100 cases, open first.",
    signals: "Imported evidence from approved local sources. Times use UTC.",
    devices: "Removable media visible to Linux and signed snapshots from paired endpoints.",
    settings: "Manage your local account, notification channels and detection policy.",
    approvals: "Review requests for the local external folder. This policy applies inside VaultSense.",
    home: "Last scan " + (m.last_scan || "pending") + " UTC  ·  " + m.mode,
    files: "Open a file record to review its hash, permissions and classification evidence.",
    activity: "Latest 200 observed changes. Select a row to inspect its evidence.",
    alerts: "Up to 200 findings, active first. Scores are rule weights, not probabilities.",
    recovery: "Compare protected files with a saved local snapshot. Lab examples are excluded.",
    audit: "Last 100 console actions across both views, including sign-ins, exports and reviews.",
    reports: "Download local evidence for the selected view. Reports can contain filenames and paths.",
  };
  setLabel(
    $("#subtitle"),
    subs[page] + (page === "home" ? "  ·  " + data.suite.user + " / " + fmt(data.suite.role) : ""),
  );
  replaceMarkup(
    $("#tools"),
    customizeTools(
      page === "recovery"
        ? button("scan", "Scan now", "scan") + button("save", "Save baseline", "plus", "primary")
        : page === "audit"
          ? button("refresh", "Refresh", "refresh")
          : page === "reports"
            ? ""
            : button("lab", "Run lab", "flask") + button("scan", "Scan now", "scan", "primary"),
    ),
  );
  const notice = [];
  if (m.background === false)
    notice.push(
      '<div class="banner warn">Background checks need review. Check feeds and device access.</div>',
    );
  if (d.suite.audit_check.ok === false)
    notice.push('<div class="banner warn">Audit verification failed. Preserve the database and key.</div>');
  if (m.vault_issues)
    notice.push(
      '<div class="banner warn">' +
        n(m.vault_issues) +
        " file versions could not be saved. Check storage and file access.</div>",
    );
  if (!ok)
    notice.push(
      '<div class="banner warn">' +
        ico("alert") +
        "<span>Partial coverage. Inventory may include earlier entries. " +
        e(
          m.error ||
            Object.entries(m.issues)
              .map(([k, v]) => k + " (" + v + ")")
              .join(" · "),
        ) +
        "</span></div>",
    );
  if (scope === "SIMULATED" && page !== "audit")
    notice.push(
      '<div class="banner">' +
        ico("flask") +
        "Synthetic examples only. These events are kept separate from your sandbox." +
        link("sandbox", "My sandbox") +
        "</div>",
    );
  replaceMarkup($("#notice"), notice.join(""));
  $("#filter").hidden = !filters[page];
  drawBody();
  document.dispatchEvent(new CustomEvent("vault:view", { detail: { page, scope } }));
}
function kpi(key, title, value, caption, icon, tone) {
  return (
    '<button class="card kpi tone-' +
    tone +
    '" data-action="go:' +
    key +
    '"><span class="row">' +
    e(title) +
    '<span class="iconblock ' +
    tone +
    '">' +
    ico(icon) +
    '</span></span><b class="num">' +
    n(value) +
    "</b><small>" +
    e(caption) +
    '</small><span class="optic" aria-hidden="true"><i></i><i></i><i></i></span></button>'
  );
}
function plot() {
  const a = data.chart,
    peak = Math.max(...a.map((x) => Math.max(x.events, x.alerts)), 3);
  const step = Math.ceil(peak / 3),
    width = Math.max(
      290,
      Math.round((document.querySelector(".workspace").clientWidth - 100) * (innerWidth <= 770 ? 1 : 0.55)) -
        28,
    );
  const x0 = 32,
    pitch = (width - 38) / 12,
    h = 130;
  let grid = "",
    bars = "";
  for (let i = 0; i <= 3; i++) {
    const y = 145 - (h * i) / 3;
    grid +=
      '<text x="20" y="' +
      (y + 4) +
      '" text-anchor="end">' +
      i * step +
      '</text><path stroke="#21402e" stroke-dasharray="' +
      (i ? "3 4" : "none") +
      '" d="M28 ' +
      y +
      "H" +
      (width - 2) +
      '"/>';
  }
  a.forEach((v, i) => {
    const x = x0 + pitch * (i + 0.5),
      w = Math.min(13, pitch * 0.31);
    if (width > 445 || i % 2 === 0)
      grid += '<text x="' + x + '" y="167" text-anchor="middle">' + v.hour.slice(-2) + "h</text>";
    [v.events, v.alerts].forEach((val, j) => {
      const y = (h * val) / (step * 3);
      bars +=
        '<rect class="bar" x="' +
        (x + (j ? 1 : -w - 1)) +
        '" y="' +
        (145 - y) +
        '" width="' +
        w +
        '" height="' +
        y +
        '" rx="3" fill="' +
        (j ? "url(#barWarm)" : "url(#barAqua)") +
        '"><title>' +
        v.hour +
        ":00 UTC · " +
        val +
        (j ? " alerts" : " events") +
        "</title></rect>";
    });
  });
  return (
    '<div class="card"><div class="cardhead"><h2>File activity</h2><span class="period">Last 12 hours</span></div><div class="chart"><svg aria-label="Hourly file events and alerts in UTC" role="img" viewBox="0 0 ' +
    width +
    ' 182" preserveAspectRatio="none">' +
    '<defs><linearGradient id="barAqua" x2="0" y2="1"><stop stop-color="#85ff92"/><stop offset="1" stop-color="#05bf6d" stop-opacity=".64"/></linearGradient><linearGradient id="barWarm" x2="0" y2="1"><stop stop-color="#ffcc85"/><stop offset="1" stop-color="#ff794d" stop-opacity=".62"/></linearGradient></defs>' +
    grid +
    bars +
    "</svg>" +
    (a.every((x) => !x.events && !x.alerts) ? '<span class="zero">No events during this period</span>' : "") +
    '</div><div class="chartfoot"><div class="legend"><span><i class="dot green"></i> Events</span><span><i class="dot gold"></i> Alerts</span></div>' +
    link("go:activity", "View activity") +
    "</div></div>"
  );
}
function wheel() {
  const f = data.files;
  let offset = 0,
    arcs = "",
    legend = "";
  Object.entries(colors).forEach(([k, color]) => {
    const count = f.filter((v) => v.classification === k).length,
      part = (count * 100) / (f.length || 1);
    if (count)
      arcs +=
        '<circle cx="86" cy="86" r="70" pathLength="100" stroke="' +
        color +
        '" stroke-dasharray="' +
        part +
        " " +
        (100 - part) +
        '" stroke-dashoffset="' +
        -offset +
        '" stroke-width="15" fill="none"/>';
    offset += part;
    legend +=
      '<div><svg width="9" height="9" aria-hidden="true"><circle cx="4.5" cy="4.5" r="4" fill="' +
      color +
      '"/></svg>' +
      fmt(k) +
      "<b>" +
      count +
      "</b></div>";
  });
  return (
    '<div class="card"><div class="cardhead"><h2>Classification</h2>' +
    link("go:files", "View files") +
    '</div><div class="ring"><div class="wheel"><svg viewBox="0 0 172 172" aria-hidden="true"><circle cx="86" cy="86" r="70" stroke="#153025" fill="none" stroke-width="15"/>' +
    arcs +
    '</svg><div class="wheeltext"><b>' +
    n(f.length) +
    '</b><small>Total files</small></div></div><div class="rlegend">' +
    legend +
    "</div></div></div>"
  );
}
function empty(title, desc, act = "") {
  return (
    '<div class="empty"><div class="iconblock">' +
    ico("folder") +
    "</div><h3>" +
    e(title) +
    "</h3><p>" +
    e(desc) +
    "</p>" +
    act +
    "</div>"
  );
}
function table(headers, rows, top = false) {
  return (
    '<div class="tablebox ' +
    (top ? "top" : "") +
    '"><table><thead><tr>' +
    headers.map((v) => "<th>" + e(v) + "</th>").join("") +
    "</tr></thead><tbody>" +
    rows.join("") +
    "</tbody></table></div>"
  );
}
function row(cols, act = "") {
  return (
    "<tr " +
    (act ? 'class="click" data-action="' + act + '"' : "") +
    ">" +
    cols.map((v) => "<td>" + v + "</td>").join("") +
    "</tr>"
  );
}
const pathCell = (p, act, label = "") =>
  '<button class="link" data-action="' +
  act +
  '"><span class="name">' +
  e(label || p.split("/").pop()) +
  '</span></button><span class="smallpath">' +
  e(label ? p : p.substring(0, p.lastIndexOf("/") + 1)) +
  "</span>";
const mono = (s) => '<span class="mono">' + e(s) + "</span>";
function listing(key, top = false) {
  let list = data[key],
    select = $("#narrow").value,
    q = $("#search").value.toLowerCase().trim();
  if (!top) {
    if (select)
      list = list.filter(
        (r) =>
          r[{ files: "classification", alerts: "status", activity: "event_type", audit: "result" }[page]] ===
          select,
      );
    if (q) list = list.filter((r) => JSON.stringify(Object.values(r)).toLowerCase().includes(q));
  } else list = list.slice(0, 5);
  if (!list.length) {
    if (!top && (q || select)) return empty("No matches", "Try a different search or filter.");
    if (key === "alerts")
      return empty("No findings in this view", "An empty list does not confirm every file is safe.");
    if (key === "audit") return empty("No actions yet", "Console activity will appear here.");
    return empty(
      "Ready for your first file",
      scope === "SANDBOX"
        ? "Place a test file in sandbox/protected/ or run a labelled lab exercise."
        : "Run the lab to create two synthetic files and check their fingerprints.",
      button("lab", "Run lab", "flask"),
    );
  }
  if (key === "events")
    return table(
      ["File", "Event", "Classification", "Observed (UTC)", ""],
      list.map((v) => {
        const act = "event:" + v.file_event_id;
        return row(
          [
            pathCell(v.source_path, act),
            tag(v.event_type),
            tag(v.classification),
            mono(v.observed_at),
            ico("next"),
          ],
          act,
        );
      }),
      top,
    );
  if (key === "alerts")
    return table(
      ["Finding", "Severity", "Status", "Rule", "Created (UTC)", ""],
      list.map((v) => {
        const act = "alert:" + v.id;
        return row(
          [
            pathCell(v.source_path, act, v.title),
            tag(v.severity),
            tag(v.status),
            mono(v.rule_id),
            mono(v.created_at),
            ico("next"),
          ],
          act,
        );
      }),
      top,
    );
  if (key === "files")
    return table(
      ["File", "Classification", "Size", "Mode", "SHA-256", ""],
      list.map((v) => {
        const act = "file:" + v.id;
        return row(
          [
            pathCell(v.file_path, act),
            tag(v.classification),
            bytes(v.file_size),
            mono(mode(v.mode)),
            mono(v.sha256.slice(0, 12) + "…"),
            ico("next"),
          ],
          act,
        );
      }),
    );
  return table(
    ["Time (UTC)", "Actor", "Action", "Target", "Result"],
    list.map((v) => row([mono(v.created_at), e(v.actor), e(fmt(v.action)), e(v.target), tag(v.result)])),
  );
}
function home() {
  const f = data.files,
    sensitive = f.filter((x) => ["CONFIDENTIAL", "RESTRICTED"].includes(x.classification)).length,
    a = data.counts;
  const active = data.alerts.filter((v) => ["OPEN", "INVESTIGATING"].includes(v.status));
  return (
    '<div class="grid kpis">' +
    kpi("files", "Tracked files", f.length, "Across two folders", "folder", "green") +
    kpi("files", "Sensitive files", sensitive, "Confidential or restricted", "lock", "violet") +
    kpi("alerts", "Active alerts", a.active, "Open or investigating", "alert", a.active ? "gold" : "green") +
    kpi("activity", "File events", a.day, "Last 24 hours", "pulse", "blue") +
    "</div>" +
    summary11() +
    homeCases() +
    '<div class="grid insights">' +
    plot() +
    wheel() +
    '</div><div class="card"><div class="cardhead"><h2>' +
    (active.length ? "Recent findings" : "Recent activity") +
    "</h2>" +
    (active.length ? link("go:alerts", "Review alerts") : link("go:activity", "All activity")) +
    "</div>" +
    listing(active.length ? "alerts" : "events", true) +
    "</div>"
  );
}
function recovery() {
  const r = data.recovery;
  const select = r.options.length
    ? '<select aria-label="Compare to baseline" id="basepick">' +
      r.options
        .map(
          (v) =>
            "<option " +
            (v.id === r.selected ? "selected" : "") +
            ' value="' +
            v.id +
            '">#' +
            v.id +
            " · " +
            e(v.captured) +
            " UTC</option>",
        )
        .join("") +
      "</select>"
    : "";
  let body = "";
  if (r.selected) {
    body = r.changes.length
      ? table(
          ["Path", "Difference", "Saved mode", "Current mode", ""],
          r.changes.map((v, i) => {
            const act = "diff:" + i;
            return row(
              [
                pathCell(v.path, act),
                e(v.reasons.join(" · ")),
                mono(v.before ? mode(v.before.mode) : "—"),
                mono(v.after ? mode(v.after.mode) : "—"),
                ico("next"),
              ],
              act,
            );
          }),
        )
      : r.state === "INCOMPLETE"
        ? empty("Comparison paused", "Fix incomplete coverage, then rescan.")
        : empty("No drift found", "The tracked hashes, owner IDs and mode bits match this baseline.");
  } else
    body = empty(
      "No baseline saved",
      "Place your own test file in sandbox/protected/ and save a snapshot of its metadata.",
    );
  return (
    '<div class="stack"><div class="card pad"><div class="toolrow"><h2>Protected folder &nbsp; ' +
    tag(r.state) +
    "</h2>" +
    select +
    "</div><p>" +
    r.available +
    " current files · " +
    (r.count ?? 0) +
    " baseline files · " +
    r.changes.length +
    " difference" +
    (r.changes.length === 1 ? "" : "s") +
    '</p><p>Checks SHA-256, Unix mode bits, owner and group IDs. Baselines store metadata only. Encrypted file copies, when available, are listed separately below.</p></div><div class="card">' +
    body +
    "</div></div>"
  );
}
function reports() {
  return (
    '<div class="grid reportcards"><div class="card pad"><div class="iconblock">' +
    ico("file") +
    "</div><h2>Findings · CSV</h2><p>Up to 200 findings, active first. Includes paths, rule IDs, severity, evidence and review status.</p>" +
    button("export:csv", "Download CSV", "down") +
    '</div><div class="card pad"><div class="iconblock blue">' +
    ico("report") +
    "</div><h2>Investigation · JSON</h2><p>Endpoint metadata, inventory, up to 200 events and 200 findings. Includes drift results for My sandbox.</p>" +
    button("export:json", "Download JSON", "down") +
    "</div></div>" +
    '<div class="card pad"><h2>Monitoring scope</h2><div class="pathbox">sandbox/protected/&nbsp;&nbsp;·&nbsp;&nbsp; Monitored files\nsandbox/external/ &nbsp;·&nbsp;&nbsp; Monitored staging folder</div>' +
    "<p>File monitoring covers these folders. External is local staging. Device metadata and approved imports appear separately.</p>" +
    "<p>Up to 300 files, 4 MiB per file, 64 MiB total, eight nested directory levels and 900 entries. Links and special files are skipped. Text, bounded DOCX, XLSX and supported PDF text are checked. Unsupported formats receive a hash only. Regular polling can miss short-lived changes.</p><p>Share reports carefully. Names, relative paths and fingerprints can identify sensitive information.</p></div>"
  );
}
function drawBody() {
  const key = page === "activity" ? "events" : page;
  if ($("#body").dataset.page !== page) $("#body").dataset.page = page;
  const result =
    suitePage(page) ??
    (page === "home"
      ? home()
      : page === "recovery"
        ? recover23() + recovery() + coverageRecovery() + vaultPage()
        : page === "reports"
          ? reportPage() + reports()
          : (page === "audit" ? auditRibbon() : "") + '<div class="card">' + listing(key) + "</div>");
  const root = $("#body"),
    box = root.querySelector(".tablebox"),
    prev = [box?.scrollLeft || 0, box?.scrollTop || 0];
  if (replaceMarkup(root, result)) {
    const next = root.querySelector(".tablebox");
    if (next && box) next.scrollTo(...prev);
  }
}
function dialog(title, html) {
  $("#detailin").innerHTML =
    '<div class="dlghead"><h2 id="dlgtitle">' +
    e(title) +
    '</h2><button type="button" aria-label="Close" data-action="close" class="iconbtn">' +
    ico("close") +
    "</button></div>" +
    html;
  if (!$("#details").open) $("#details").showModal();
  document.dispatchEvent(new Event("vault:dialog"));
}
const facts = (items) =>
  "<dl>" + items.map(([a, b]) => "<dt>" + e(a) + "</dt><dd>" + e(b) + "</dd>").join("") + "</dl>";
const evidence = (title, value) =>
  '<span class="label">' + e(title) + '</span><div class="evidence">' + e(value) + "</div>";
function detail(kind, id) {
  const d = data;
  if (kind === "diff") {
    const x = d.recovery.changes[id];
    const section = (name, v) =>
      evidence(
        name,
        v ? "Mode " + mode(v.mode) + " · UID " + v.uid + " · GID " + v.gid + "\n" + v.sha256 : "Absent",
      );
    return dialog(
      "Baseline comparison",
      evidence("Relative path", x.path) +
        "<p>" +
        e(x.reasons.join(" · ")) +
        "</p>" +
        section("Saved", x.before) +
        section("Current", x.after),
    );
  }
  const file = kind === "file",
    alert = kind === "alert";
  const v = file
    ? d.files.find((x) => x.id === id)
    : alert
      ? d.alerts.find((x) => x.id === id)
      : d.events.find((x) => x.file_event_id === id);
  if (!v) return;
  const info = file
    ? [
        ["Size", bytes(v.file_size)],
        ["Owner / group", v.uid + " / " + v.gid],
        ["Last verified", v.last_scanned + " UTC"],
      ]
    : [
        ["Observed", v.observed_at + " UTC"],
        ["Event", fmt(v.event_type)],
        ["Evidence", v.detail],
      ];
  if (alert) info.push(["Rule", v.rule_id], ["Score", v.risk_score + " / 100 · Rule weight"]);
  info.push(
    ["Source", sourceName(v.origin || v.data_source)],
    ["Unix mode", mode(v.mode)],
    ["Content signals", v.reasons.join(" · ")],
  );
  let body =
    '<div class="actions">' +
    tag(v.classification) +
    (alert ? tag(v.severity) + tag(v.status) : "") +
    "</div>";
  if (alert) body += "<p>" + e(v.description) + "</p>";
  body +=
    evidence("Relative path", v.file_path || v.source_path) + facts(info) + evidence("SHA-256", v.sha256);
  if (reviewer() && (v.origin || v.data_source) === "SANDBOX") {
    const id21 = file ? v.id : v.file_id;
    body += actions(
      lBtn("journey:" + id21, "File journey", "history", true),
      file && admin() && lOcrFile(v) ? lBtn("ocr:" + id21, "Read with OCR", "scan") : "",
      alert ? lBtn("review:" + v.id, "Give feedback", "log") : "",
    );
  }
  body += link("lineage:" + v.sha256, "Fingerprint history");
  if (v.prior_sha256 && v.prior_sha256 !== v.sha256) body += evidence("Previous SHA-256", v.prior_sha256);
  if (file) body += fileControl(v);
  if (alert && data.suite.role !== "VIEWER")
    body +=
      '<div class="label">Update review status</div><div class="actions">' +
      ["INVESTIGATING", "RESOLVED", "DISMISSED", "OPEN"]
        .filter((s) => v.status !== s)
        .map((s) =>
          button(
            "triage:" + id + ":" + s,
            { INVESTIGATING: "Investigate", RESOLVED: "Resolve", DISMISSED: "Dismiss", OPEN: "Reopen" }[s],
            "",
            s === "INVESTIGATING" ? "primary" : "",
          ),
        )
        .join("") +
      "</div>";
  dialog(file ? "File evidence" : alert ? v.title : "Event evidence", body);
}
async function lineage(digest) {
  const active = scope;
  try {
    const x = await request("history/" + digest + "?scope=" + active);
    if (!token || scope !== active || !$("#details").open) return;
    const lines = x.events
      .map(
        (r) =>
          '<li><div class="row">' +
          tag(r.event_type) +
          mono(r.observed_at) +
          '</div><div class="pathname">' +
          e(r.source_path) +
          "</div></li>",
      )
      .join("");
    const body =
      "<p>Identical bytes may appear at several paths. The history cannot establish who copied a file or in which direction.</p>" +
      evidence("SHA-256", digest) +
      evidence("Tracked paths", x.paths.length ? x.paths.join("\n") : "No longer tracked") +
      '<div class="label">Latest observations · UTC · Up to 50</div><ol class="timeline">' +
      lines +
      "</ol>";
    dialog("Fingerprint history", body);
    $("#details").scrollTop = 0;
  } catch (err) {
    $("#details").close();
    toast(err.message, true);
  }
}
async function exportReport(kind) {
  const selectedScope = scope,
    originalToken = token;
  try {
    const file = await request("report/" + kind + query(), "GET", "", true);
    if (!token || token !== originalToken) return;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(file);
    a.download = "vaultsense-" + selectedScope.toLowerCase() + "." + kind;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
    await load();
  } catch (err) {
    toast(err.message, true);
  }
}
async function act(action) {
  const [cmd, arg, value] = action.split(":");
  if (cmd === "v23") return act23(action.split(":").slice(1));
  if (cmd === "l21") return lAction(action.split(":").slice(1));
  if (cmd === "r20") return rAction(action.split(":").slice(1));
  if (cmd === "pro") return proAction(action.split(":").slice(1));
  if (cmd === "vx") return control(action.split(":").slice(1));
  switch (cmd) {
    case "export":
      return exportReport(arg);
    case "menu":
      document.body.classList.add("open-nav");
      return;
    case "dismiss":
      document.body.classList.remove("open-nav");
      return;
    case "go":
      go(arg);
      return;
    case "close":
      $("#details").close();
      return;
    case "lineage":
      return lineage(arg);
    case "event":
    case "alert":
    case "file":
    case "diff":
      detail(cmd, Number(arg));
      return;
    case "lab":
      dialog(
        "Run a labelled exercise",
        '<p><strong>Exposure drill</strong> copies a short passage into a second document and adds a fake API key. Check the two detection rules and download the case PDF.</p><p><strong>Payroll drill</strong> creates a synthetic restricted payroll record, changes it and writes the same updated bytes to the external lab folder. Review the linked findings and timeline in one case.</p><p><strong>Example files</strong> creates one matching pair for the basic fingerprint test. Each exercise leaves two new files in Lab examples. Your own files stay untouched.</p><div class="actions">' +
          button("close", "Cancel") +
          button("exercise", "Create example files", "flask") +
          button("drill", "Run payroll drill", "pulse") +
          button("exposure", "Run exposure drill", "shield", "primary") +
          "</div>",
      );
      return;
    case "save":
      dialog(
        "Save a baseline",
        '<p>Save a new snapshot of hashes, mode bits and ownership in protected/. Use a known-good folder. Earlier snapshots remain available.</p><div class="actions">' +
          button("close", "Cancel") +
          button("confirmbase", "Save snapshot", "plus", "primary") +
          "</div>",
      );
      return;
  }
  if (acting) {
    toast("Please wait for the current action to finish.");
    return;
  }
  acting = true;
  $("#details").close();
  try {
    if (cmd === "logout") {
      try {
        await request("logout", "POST");
      } finally {
        lock();
      }
      return;
    }
    if (cmd === "sandbox") {
      scope = $("#scope").value = "SANDBOX";
    }
    if (cmd === "scan") {
      toast("Scanning both folders…");
      const r = await request("scan", "POST");
      toast(
        Object.keys(r.issues).length
          ? "Scan incomplete. Review skipped entries."
          : r.recorded
            ? "Manual scan · " + r.recorded + " new event" + (r.recorded === 1 ? "" : "s")
            : "No new changes · " +
              rQuantity(r.seen, "file") +
              " checked · " +
              rQuantity(r.recent_auto, "automatic sandbox event") +
              " in 10 min",
      );
    }
    if (cmd === "drill" || cmd === "exposure") {
      toast(
        cmd === "exposure" ? "Checking a synthetic excerpt and fake key…" : "Running the payroll exercise…",
      );
      const drill = await request(cmd === "exposure" ? "exposure-drill" : "payroll-drill", "POST");
      scope = $("#scope").value = "SIMULATED";
      await load();
      go("cases");
      await showCase(drill.id);
      return;
    }
    if (cmd === "exercise") {
      const r = await request("example", "POST");
      scope = $("#scope").value = "SIMULATED";
      page = "alerts";
      $("#search").value = "";
      $("#narrow").innerHTML = filters.alerts
        .map((s, i) => '<option value="' + (i ? s : "") + '">' + fmt(s) + "</option>")
        .join("");
      toast("Example created · " + r.created);
    }
    if (cmd === "confirmbase") {
      base = (await request("baselines", "POST")).id;
      toast("Baseline saved");
    }
    if (cmd === "triage") {
      await request("alerts/" + arg + "/" + value, "POST");
      toast("Review status updated");
    }
    await load();
  } catch (err) {
    toast(err.message, true);
  } finally {
    acting = false;
  }
}
document.addEventListener("click", (evt) => {
  const node = evt.target.closest("[data-action]");
  if (node) act(node.dataset.action);
});
document.addEventListener("keydown", (evt) => {
  if (evt.key === "Escape") document.body.classList.remove("open-nav");
});
$("#search").oninput = drawBody;
$("#narrow").onchange = () => {
  $("#narrow").blur();
  drawBody();
};
$("#scope").onchange = () => {
  $("#scope").blur();
  scope = $("#scope").value;
  $("#search").value = "";
  $("#narrow").selectedIndex = 0;
  load();
};
$("#body").onchange = (evt) => {
  if (evt.target.id === "basepick") {
    base = evt.target.value;
    load();
  }
};
let resizing;
window.addEventListener("resize", () => {
  clearTimeout(resizing);
  resizing = setTimeout(() => {
    if (data && page === "home") drawBody();
  }, 160);
});
setInterval(() => {
  if (
    token &&
    !acting &&
    !loading &&
    $("#intro").hidden &&
    !document.hidden &&
    !$("#details").open &&
    !["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement?.tagName)
  )
    load();
}, 5000);
window.addEventListener("DOMContentLoaded", () => {
  if (token) load();
});
