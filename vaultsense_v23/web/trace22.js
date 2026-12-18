"use strict";

// Receipt, Linux activity, and imported leads have different evidentiary weight.
let tFilter = "all";
document.addEventListener("vault:locked", () => {
  tFilter = "all";
});
const tModes = {
  KERNEL: "Linux file events",
  HANDLE: "Open file checks",
  MOVES: "Move tracking",
  APP: "Console only",
};
const tMethods = { WRITE: "Linux write", CLOSE: "Writable close", HANDLE: "Possible writer" };
const tActions = { TRANSFER: "Approved transfer", DECOY: "Decoy created", ISOLATE: "Isolated file" };
const tFilters = {
  all: "All",
  console: "Console",
  linux: "Linux",
  audit: "Imported",
  route: "Moved or transferred",
  unknown: "Unknown",
};
function tSummary(v) {
  const a = v.trace,
    p = a.console,
    list = a.linux,
    leads = v.observations;
  const base = {
    account: "Unknown",
    app: "Unknown",
    type: "unknown",
    label: "Unknown",
    mood: "muted",
    at: v.stamp,
  };
  if (a.integrity === "MISMATCH") return { ...base, label: "Integrity warning", mood: "red" };
  if (p) return { ...p, type: "console", label: tActions[p.action], mood: "" };
  if (list.length > 1)
    return {
      ...base,
      type: "linux",
      label: "Review writers",
      account: "Multiple",
      app: list.length + (a.excess ? "+" : "") + " processes",
      mood: "gold",
    };
  if (list.length) {
    const z = list[0];
    return { ...z, type: "linux", label: tMethods[z.method], mood: z.method === "WRITE" ? "" : "gold" };
  }
  if (leads.length > 1)
    return {
      ...base,
      type: "audit",
      label: "Review matches",
      account: "Multiple",
      app: leads.length + " records",
      mood: "gold",
    };
  if (leads.length) {
    const z = leads[0];
    return {
      ...base,
      type: "audit",
      account: z.actor || "Unknown",
      app: z.process || "Unknown",
      label: "Audit lead",
      mood: "gold",
    };
  }
  return base;
}
function tBadge(v) {
  const a = tSummary(v);
  return rLabel(a.label, a.mood);
}
function tActor(v, showType = false) {
  const a = tSummary(v);
  return (
    '<span class="t-account">' +
    e(a.account) +
    '</span><small class="t-app">' +
    e(a.app) +
    "</small>" +
    (showType && (a.type !== "unknown" || v.trace.integrity === "MISMATCH") ? tBadge(v) : "")
  );
}
function tPath(v) {
  const a = v.trace;
  if (a.movement) return a.movement;
  if (a.console?.source && a.console?.destination) return a.console;
  return null;
}
function tClock(stamp, offset) {
  const d = Date.parse(stamp.replace(" ", "T") + "Z");
  if (!Number.isFinite(d)) return stamp;
  return new Date(d + 60000 * offset).toISOString().slice(0, 19).replace("T", " ");
}
function tRoute(p) {
  if (!p) return "";
  return (
    '<div class="t-route"><div><small>From</small><span>' +
    e(p.source) +
    "</span></div>" +
    ico("arrow") +
    "<div><small>To</small><span>" +
    e(p.destination) +
    "</span></div></div>"
  );
}
function tReason(v) {
  if (v.trace.integrity === "MISMATCH")
    return "Saved evidence failed its integrity check. Review the original records before using this event.";
  if (!v.host)
    return "This observation has no saved host or local identity evidence. Older records can remain unknown.";
  if (v.trace.movement)
    return "A paired move and the same file identity link both paths. The move record does not name a user.";
  if (v.trigger === "STARTUP")
    return "The file was already present at startup. Its original writer was not observed.";
  if (v.kind === "DELETED")
    return "A scan recorded the file’s absence. There is no matching identity record for the removal.";
  if (v.kind === "SCANNED") return "An inventory or classification check does not identify the writer.";
  return "No matching account evidence. The process may have exited before capture. File ownership alone cannot identify a writer.";
}
function tEvidence(v) {
  const a = v.trace,
    p = a.console;
  const parts = [];
  if (a.integrity === "MISMATCH") return '<p class="t-issue">' + e(tReason(v)) + "</p>";
  if (p) {
    parts.push(
      '<div class="t-proof"><b>' +
        e(tActions[p.action]) +
        "</b><p>" +
        e(
          p.action === "TRANSFER"
            ? "Requested by " + p.requester + " · Approved by " + p.account + " · Transfer #" + p.ref
            : "Console account " + p.account,
        ) +
        "</p><small>VaultSense X · " +
        e(p.at) +
        " UTC</small></div>",
    );
  }
  if (a.movement)
    parts.push(
      "<p>Paired Linux move · " + e(a.movement.at) + " UTC · Matching file identity and SHA-256</p>",
    );
  if (a.linux.length > 1)
    parts.push(
      '<p class="t-issue">Multiple processes were observed. Review each record before assigning an account.' +
        (a.excess ? " Showing five." : "") +
        "</p>",
    );
  for (const z of a.linux) {
    parts.push(
      '<div class="t-proof"><b>' +
        e(z.account) +
        " · " +
        e(z.app) +
        "</b><p>" +
        e(tMethods[z.method]) +
        " · UID " +
        e(z.uid) +
        " · PID " +
        e(z.pid) +
        "</p><small>" +
        e(z.at) +
        " UTC · " +
        e(
          z.method === "WRITE"
            ? "A Linux process modified this file."
            : z.method === "HANDLE"
              ? "The process had a writable handle. A write is unconfirmed."
              : "The process closed a writable file. A write is unconfirmed.",
        ) +
        "</small></div>",
    );
  }
  if (a.integrity === "VERIFIED")
    parts.push('<span class="t-seal">' + ico("shield") + " Local evidence integrity checked</span>");
  if (!p && !a.linux.length && !v.observations.length) parts.push("<p>" + e(tReason(v)) + "</p>");
  return '<div class="t-evidence">' + parts.join("") + tRoute(tPath(v)) + "</div>";
}
function tField(icon, k, v, sub) {
  return (
    "<div><small>" +
    ico(icon) +
    e(k) +
    "</small><strong>" +
    e(v) +
    "</strong><span>" +
    e(sub) +
    "</span></div>"
  );
}
function tSpot(v, s) {
  const a = tSummary(v),
    p = tPath(v);
  const hint =
    a.type === "unknown"
      ? tReason(v)
      : a.type === "console"
        ? a.action === "TRANSFER"
          ? "Requested by " + a.requester + " · Approved by " + a.account + " · Receipt #" + a.ref
          : "Recorded under the signed-in console account."
        : a.type === "audit"
          ? "Imported endpoint match within ten seconds. Review the original audit record."
          : a.method === "WRITE"
            ? "Linux reported a write. The account belongs to the process and may be shared."
            : "This is a lead. Open the journey to review every candidate and its source.";
  return (
    '<section class="card t-spot"><div class="t-top"><div>' +
    ico("file") +
    "<strong>" +
    e(v.path) +
    "</strong></div>" +
    tBadge(v) +
    "</div>" +
    '<div class="t-fields">' +
    tField(
      "user",
      "Who",
      a.account,
      a.type === "console"
        ? "Console account"
        : a.uid !== undefined
          ? "Process UID " + a.uid
          : a.type === "unknown"
            ? "No account record"
            : "Review candidate",
    ) +
    tField("desktop", "Application", a.app, a.pid ? "Process " + a.pid : fmt(v.kind)) +
    tField(
      "history",
      "Observed",
      tClock(v.stamp, s.offset).slice(11),
      tClock(v.stamp, s.offset).slice(0, 10) + " · " + rZone(s.offset),
    ) +
    tField("nodes", "Device", v.host || "Unknown", fmt(v.kind) + " · " + lSrc[v.trigger]) +
    "</div>" +
    tRoute(p) +
    '<div class="t-foot"><p>' +
    e(hint) +
    "</p>" +
    lBtn("journey:" + v.fid + ":" + v.id, "File journey", "history") +
    "</div></section>"
  );
}
function tView(s) {
  const d = s.sensor;
  const status = d.enabled ? tModes[d.mode] : "Linux capture off";
  const hint = !d.enabled
    ? "This launch uses console actions and imported records only."
    : d.mode === "KERNEL"
      ? "Tracking writes to monitored files. Quick exits and unsupported operations may leave the account unknown."
      : d.mode === "HANDLE"
        ? "Checking writable files for possible writers under the service account. Fast changes may show Unknown."
        : d.mode === "MOVES"
          ? "Paired moves can show both paths. Process identity is unavailable."
          : "Console receipts and imported records are available.";
  const rows = s.events.filter(
    (x) =>
      tFilter === "all" ||
      (tFilter === "route"
        ? !!tPath(x)
        : tFilter === "audit"
          ? x.observations.length > 0
          : tFilter === "linux"
            ? x.trace.linux.length > 0
            : tSummary(x).type === tFilter),
  );
  const filters = Object.entries(tFilters)
    .map(
      ([k, t]) =>
        '<button type="button" data-action="l21:filter22:' +
        k +
        '" aria-pressed="' +
        (k === tFilter) +
        '">' +
        e(t) +
        "</button>",
    )
    .join("");
  const head =
    '<div class="card t-live"><div><div class="t-title">' +
    ico("radar") +
    "<h2>File attribution</h2>" +
    rLabel(status, d.mode === "KERNEL" ? "" : "gold") +
    "</div>" +
    "<p>" +
    e(hint) +
    "</p></div>" +
    actions(
      lBtn("auditHelp", "How it works", "info"),
      admin() ? lBtn("probe22", "Test attribution", "flask", true) : "",
    ) +
    "</div>";
  const warn =
    d.warning || d.dropped
      ? '<div class="r-notice">' +
        ico("alert") +
        "<span>" +
        e(d.warning) +
        " " +
        (d.dropped ? e(d.dropped) + " capture gaps reported. Some activity may be missing." : "") +
        "</span></div>"
      : "";
  return (
    head +
    warn +
    '<div class="r-select t-filters" role="group" aria-label="Filter evidence">' +
    filters +
    "</div>" +
    (rows.length
      ? tSpot(rows[0], s)
      : rEmpty(
          "No matching observations",
          s.events.length
            ? "Choose another evidence filter."
            : "New sandbox activity will appear here. Test attribution uses a separate temporary project.",
        )) +
    (rows.length
      ? lRows(
          "File observations",
          ["UTC", "File", "Account · app", "Evidence", "Details"],
          rows.map((x) => {
            const cmd = "journey:" + x.fid + ":" + x.id;
            return row(
              [
                lTime(x.stamp),
                pathCell(x.path, "l21:" + cmd),
                tActor(x),
                tBadge(x) + (tPath(x)?.method === "MOVE" ? rLabel("Move") : ""),
                lBtn(cmd, "Journey", "history"),
              ],
              "l21:" + cmd,
            );
          }),
          "No matching observations.",
          mono(rows.length + " / " + s.events.length),
        )
      : "") +
    '<p class="l-note">Newest matches from the last 60 sandbox events. ' +
    (d.enabled ? e(d.covered + " of " + d.total + " folders watched for local evidence. ") : "") +
    (d.moves ? "Move pairing on. " : "Move pairing unavailable. ") +
    "Use Activity for older files.</p>"
  );
}
function tHelp() {
  dialog(
    "How file attribution works",
    "<p><strong>Console receipt</strong> · A signed-in account created a decoy, isolated a file or approved a transfer. The requester and approver are recorded separately.</p>" +
      "<p><strong>Linux write</strong> · A file event identified the process. The effective account may be shared. A writable close or open handle only identifies a possible writer. Quick exits can leave no match.</p>" +
      "<p><strong>Open file checks</strong> · When direct events are unavailable, VaultSense compares changed files with open descriptors under its Linux account. It saves process details only for matching files. Use --app-only at launch to disable Linux capture.</p>" +
      "<p><strong>File move</strong> · A move pair must match the previous file and its SHA-256. Identical copies alone cannot show direction.</p>" +
      "<p><strong>Audit lead</strong> · Signals → Import events → Endpoint audit accepts authorized records with timestamp, hostname, username, process, event_type and relative_path or sha256. Matches require the same host, a time within ten seconds and agreement on every supplied file identifier.</p>" +
      "<p>Coverage is limited to protected/ and external/ while the console runs. Older events can remain unknown. A local integrity check verifies the saved evidence against its event. It cannot identify a person.</p>" +
      actions(button("close", "Close")),
  );
}
function tResult(x) {
  const w = x.writer,
    r = x.receipt;
  const title = !x.operator_ok
    ? "Transfer check needs review"
    : !w
      ? "Console test passed"
      : "Attribution test passed";
  const info = !w
    ? "The test did not identify a Linux process. Review the capture mode."
    : w.method === "WRITE"
      ? "Linux matched the test process to a write."
      : "The known test process matched. In normal activity, this type of evidence identifies a possible writer.";
  dialog(
    title,
    "<p>A temporary project checked one writer and an approved copy. Your sandbox history is unchanged.</p>" +
      '<div class="t-test"><strong>Linux process</strong>' +
      rLabel(w ? tMethods[w.method] : "Unknown", w?.method === "WRITE" ? "" : "gold") +
      "</div>" +
      facts([
        ["Account", w ? w.account + " · UID " + w.uid : "Unknown"],
        ["Application", w ? w.app + " · PID " + w.pid : "Unknown"],
        ["Device", x.host],
        ["Observed", x.observed + " UTC"],
        ["Detection", lSrc[x.trigger] + " · " + x.seconds + " s"],
      ]) +
      "<p>" +
      e(info) +
      "</p>" +
      '<div class="t-test"><strong>Training transfer</strong>' +
      rLabel(x.operator_ok ? "Receipt verified" : "Check needed", x.operator_ok ? "" : "red") +
      "</div>" +
      (r
        ? facts([
            ["Requested by", r.requester],
            ["Approved by", r.account],
          ]) + tRoute(r)
        : "<p>No verified receipt for the test copy.</p>") +
      actions(button("close", "Done", "shield", "primary")),
  );
  $("#details").scrollTop = 0;
}
