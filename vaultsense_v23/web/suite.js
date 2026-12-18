"use strict";
Object.assign(paths, {
  case: "M3 7h18v13H3z M8 7V4h8v3 M3 11q9 4 18 0 M12 11v4",
  nodes: "M3 5h6v5H3z M15 15h6v5h-6z M15 3h6v5h-6z M9 7l6-2 M6 10v7h9",
  settings: "M3 6h4 M11 6h10 M7 4h4v4H7z M3 17h10 M17 17h4 M13 15h4v4h-4z",
});
const admin = () => data.suite.role === "ADMIN",
  reviewer = () => data.suite.role !== "VIEWER";
function allowed(page) {
  if (["approvals", "health"].includes(page)) return admin();
  if (["live", "risk", "inbox", "audit", "reports", "signals", "devices"].includes(page)) return reviewer();
  return true;
}
function customizeTools(markup) {
  if (page === "live") return lTools();
  if (page === "risk") return rTools();
  if (!admin()) markup = button("refresh", "Refresh", "refresh");
  if (page === "inbox" || page === "coverage")
    markup =
      page === "coverage" && admin()
        ? button("pro:options", "Controls", "settings") +
          button("pro:versions-check", "Verify now", "shield", "primary")
        : button("refresh", "Refresh", "refresh");
  if (page === "signals") markup = admin() ? button("vx:import", "Import events", "plus", "primary") : "";
  if (page === "devices")
    markup = admin()
      ? button("vx:agent", "Get exporter", "down") + button("vx:pair", "Pair endpoint", "plus", "primary")
      : "";
  if (["cases", "approvals", "settings"].includes(page)) markup = button("refresh", "Refresh", "refresh");
  if (page === "files") markup = button("vx:paste", "Check text", "shield") + markup;
  if (page === "audit" && admin()) markup = button("vx:verify-audit", "Verify records", "shield", "primary");
  return markup;
}
const pane = (h, t, body = "") =>
  '<section class="card pad vx"><h2>' + e(h) + "</h2><p>" + e(t) + "</p>" + body + "</section>";
const rowsBox = (title, h, rows, none, more = "") =>
  '<section class="card vx"><div class="cardhead"><h2>' +
  e(title) +
  "</h2>" +
  more +
  "</div>" +
  (rows.length ? table(h, rows) : '<p class="vxnone">' + e(none) + "</p>") +
  "</section>";
const stack = (...items) => '<div class="stack">' + items.join("") + "</div>";
const actions = (...items) => '<div class="actions">' + items.join("") + "</div>";
const vb = (a, l, primary = false) => button("vx:" + a, l, "", primary ? "primary" : "");
const input = (id, name, val = "", type = "text", attr = "") =>
  '<label class="vxfield">' +
  e(name) +
  '<input type="' +
  type +
  '" id="x' +
  id +
  '" value="' +
  e(val) +
  '" ' +
  attr +
  "></label>";
const checkbox = (id, name, on) =>
  '<label class="vxcheck"><input type="checkbox" id="x' +
  id +
  '" ' +
  (on ? "checked" : "") +
  ">" +
  e(name) +
  "</label>";
const choice = (id, name, options, selected) =>
  '<label class="vxfield">' +
  e(name) +
  '<select id="x' +
  id +
  '">' +
  options
    .map(
      (x) =>
        '<option value="' +
        e(x[0]) +
        '" ' +
        (String(x[0]) === String(selected) ? "selected" : "") +
        ">" +
        e(x[1]) +
        "</option>",
    )
    .join("") +
  "</select></label>";
const val = (id) => $("#x" + id).value;
const score = (v) => '<b class="score ' + (v >= 80 ? "hot" : v >= 45 ? "warm" : "") + '">' + n(v) + "</b>";
const shade = (s) => '<span class="muted">' + e(s) + "</span>";
const flag = (ok, label) => '<span class="tag ' + (ok ? "green" : "") + '">' + e(label) + "</span>";
function homeCases() {
  const s = data.suite,
    active = s.cases.filter((k) => !k.closed);
  const top = active.sort((a, b) => b.score - a.score)[0];
  if (!top) return "";
  return (
    '<section class="casebar"><span class="caseicon">' +
    ico("case") +
    '</span><div><span class="label">Highest priority in view &nbsp; / &nbsp; Case #' +
    top.id +
    "</span><h2>" +
    e(top.title) +
    "</h2><small>" +
    e(top.path) +
    " · " +
    n(top.total) +
    " finding" +
    (top.total === 1 ? "" : "s") +
    '</small></div><div class="caseend">' +
    score(top.score) +
    vb("case:" + top.id, "Review case", true) +
    "</div></section>"
  );
}
function casePage() {
  const q = $("#search").value.toLowerCase().trim(),
    status = $("#narrow").value;
  const a = data.suite.cases.filter(
    (k) => (!status || k.status === status) && (!q || JSON.stringify(k).toLowerCase().includes(q)),
  );
  const active = a.filter((k) => !k.closed);
  const cards = [
    ["Active", active.length],
    ["Unassigned", active.filter((k) => !k.assignee).length],
    ["Covered findings", a.reduce((x, k) => x + k.total, 0)],
    ["Closed", a.length - active.length],
  ];
  return stack(
    '<div class="ministats">' +
      cards.map(([l, v]) => '<div class="card"><small>' + l + "</small><b>" + n(v) + "</b></div>").join("") +
      "</div>",
    rowsBox(
      "Investigation queue",
      ["Case / file", "Priority", "Rules", "Owner", "Status", "Last seen"],
      a.map((k) => {
        const cmd = "vx:case:" + k.id;
        return row(
          [
            pathCell(k.path, cmd, "#" + k.id + " · " + k.title),
            score(k.score),
            e(k.rules.join(" · ")),
            e(k.assignee || "Unassigned"),
            tag(k.status),
            mono(k.updated),
          ],
          cmd,
        );
      }),
      q || status
        ? "No cases match this filter."
        : "No findings in this view yet. Cases are created from detected events.",
    ),
  );
}
async function showCase(id) {
  const o = await request("case/" + Number(id)),
    k = data.suite.cases.find((v) => v.id === Number(id));
  const events = o.events
    .map(
      (t) =>
        '<li><div class="row">' +
        tag(t.event_type) +
        mono(t.observed_at) +
        '</div><div class="pathname">' +
        e(t.source_path) +
        "</div><small>" +
        e(t.detail) +
        " · " +
        e(t.sha256.slice(0, 12)) +
        "</small></li>",
    )
    .join("");
  const f = o.alerts
    .map(
      (a) =>
        '<div class="vxfinding">' +
        tag(a.severity) +
        "<span>" +
        e(a.rule_id + " · " + a.title) +
        "</span>" +
        tag(a.status) +
        "</div>" +
        (["VS-13", "VS-14"].includes(a.rule_id) ? '<p class="vxreason">' + e(a.description) + "</p>" : ""),
    )
    .join("");
  let body =
    actions(tag(k.status), score(k.score), shade(k.why)) +
    "<p>Review related observations by path or exact content. A match does not identify an actor or transfer direction.</p>" +
    f;
  if (reviewer()) {
    body +=
      '<div class="vxpdf">' +
      button("vx:evidence:" + Number(id), "Download evidence PDF", "down", "primary") +
      "<p>Automatic case summary with timing, risk reasons and recommended actions. Paths, file text and notes are excluded.</p></div>";
    body +=
      '<div class="vxedit">' +
      choice(
        "owner",
        "Reviewer",
        [["", "Unassigned"], ...data.suite.reviewers.map((n) => [n, n])],
        o.case.assignee,
      ) +
      choice(
        "outcome",
        "Update all linked findings",
        [
          ["", "Keep status"],
          ["INVESTIGATING", "Investigate"],
          ["RESOLVED", "Resolve"],
          ["DISMISSED", "Dismiss · false positive"],
          ["OPEN", "Reopen"],
        ],
        "",
      ) +
      '<label class="vxfield">Investigation note<textarea id="xnote" maxlength="600" rows="2" placeholder="Add a reason when closing. Avoid personal data."></textarea></label>' +
      actions(vb("update:" + id, "Save review", true)) +
      "</div>";
    if (o.notes.length)
      body +=
        '<div class="label">Review history</div>' +
        o.notes
          .map(
            (x) =>
              '<p class="note"><strong>' +
              e(x.actor) +
              "</strong> · " +
              e(x.stamp) +
              "<br>" +
              e(x.body) +
              "</p>",
          )
          .join("");
  }
  if (o.related?.length)
    body +=
      '<div class="label">Related leads · verify attribution</div>' +
      o.related
        .map(
          (t) =>
            '<p class="note"><strong>' +
            e(t.source) +
            " · " +
            e(t.kind) +
            "</strong><br>" +
            e(t.stamp) +
            " UTC · " +
            e(t.join) +
            "<br>" +
            e([t.host, t.ip, t.actor, t.process].filter(Boolean).join(" · ") || "Unknown") +
            "</p>",
        )
        .join("");
  body += '<div class="label">File timeline · UTC</div><ol class="timeline">' + events + "</ol>";
  dialog("Case #" + id, body);
  $("#details").scrollTop = 0;
}
function fileControl(v) {
  if (!reviewer() || v.origin !== "SANDBOX" || !v.file_path.startsWith("protected/")) return "";
  return actions(
    vb("request:" + v.id, "Request transfer"),
    admin() && /\.pdf$/i.test(v.file_path) ? button("pro:stamp:" + Number(v.id), "Watermark copy") : "",
    admin() ? vb("hold:" + v.id, "Isolate file") : "",
  );
}
function vaultPage() {
  if (!admin()) return "";
  const v = data.suite.vault;
  return (
    '<div class="vspace"></div>' +
    stack(
      pane(
        "Encrypted version history",
        (data.suite.policy.versions ? "Automatic capture on" : "Automatic capture off") +
          " · " +
          n(v.count) +
          " versions · " +
          bytes(v.used) +
          " of " +
          bytes(v.limit) +
          ". Protected sandbox files only. Restore creates a new private copy in sandbox/restored. Original files are untouched.",
        link("go:settings", "Version settings"),
      ),
      rowsBox(
        "Latest versions",
        ["Version", "Path", "Captured UTC", "Bytes", "Integrity", "Recovery"],
        v.versions.map((x) =>
          row([
            mono("#" + x.id),
            e(x.path),
            mono(x.stamp),
            bytes(x.size),
            vb("verify:" + x.id, "Verify"),
            vb("restore:" + x.id, "Restore copy"),
          ]),
        ),
        "No protected versions saved yet.",
      ),
      rowsBox(
        "Isolated files",
        ["Original path", "Held UTC", "Fingerprint", "Action"],
        v.holds.map((x) =>
          row([
            e(x.source),
            mono(x.stamp),
            mono(x.digest.slice(0, 12)),
            vb("release:" + x.id, "Release copy"),
          ]),
        ),
        "No files awaiting review.",
      ),
    )
  );
}
function approvalsPage() {
  const v = data.suite.vault;
  const active = data.suite.response_counts?.active || 0;
  return stack(
    active
      ? pane(
          "Transfer pause in effect",
          "Open Risk center and choose Response to review the affected files and end times.",
          link("go:risk", "Risk center"),
        )
      : "",
    pane(
      "Controlled staging",
      "Requests are bound to the original fingerprint. Approving a request copies the unchanged file into sandbox/external. The operating system can still copy files independently.",
      link("go:files", "Request from a file"),
    ),
    rowsBox(
      "Latest requests",
      ["File", "Requester", "Submitted UTC", "Status", "Decision"],
      v.requests.map((x) =>
        row([
          e(x.source),
          e(x.requester),
          mono(x.stamp),
          tag(x.state),
          x.state === "PENDING"
            ? actions(vb("approve:" + x.id, "Approve"), vb("deny:" + x.id, "Deny"))
            : e(x.decision || "Policy"),
        ]),
      ),
      "Select a protected file and request a transfer.",
    ),
  );
}
function signalsPage() {
  const s = data.suite.signals;
  return stack(
    rowsBox(
      "Activity by reported user",
      ["Account", "Host", "Last active hour", "Events", "Risk", "Model", "Evidence"],
      s.scores.map((x) =>
        row([
          e(x.actor),
          e(x.host),
          mono(x.bucket + ":00"),
          n(x.count),
          score(x.score),
          e(x.model === null ? x.training + " prior hours" : x.model.toFixed(3)),
          e(x.why.join(" · ") || "No indicators"),
        ]),
      ),
      "Import events with both a hostname and an account to start a baseline.",
    ),
    rowsBox(
      "Cross-tool timeline",
      ["Time UTC", "Source", "Observation", "Host / IP", "Actor / process", "Related evidence"],
      s.events.map((x) =>
        row([
          mono(x.stamp),
          e(x.source),
          e(x.kind) + " " + tag(x.severity),
          e([x.host, x.ip].filter(Boolean).join(" · ") || "Unknown"),
          e([x.actor, x.process].filter(Boolean).join(" · ") || "Unknown"),
          e(x.links.join(" / ") || "—"),
        ]),
      ),
      "No imported events. Add a local JSON or JSONL export.",
    ),
    admin()
      ? pane(
          "Local project sync",
          data.suite.policy.bridge
            ? "Enabled. Review feed status below."
            : "Off. Enable read-only sync from the policy dialog to import local TraceForge and Cyber Sentinel X alerts automatically.",
          vb("policy", "Edit policy"),
        )
      : "",
    pane(
      "How links are found",
      "The timeline compares shared IPs, hosts or fingerprints within ten minutes. A link is a lead to review. Reported users and processes come from the imported source. A model score needs 24 varied prior active hours. Up to 1,200 recent events are considered.",
      Object.keys(s.feeds).length
        ? evidence(
            "Local feed status",
            Object.entries(s.feeds)
              .map(([k, v]) => k + " · " + v)
              .join("\n"),
          )
        : "",
    ),
  );
}
function devicesPage() {
  const s = data.suite.signals;
  return stack(
    pane(
      "Removable storage",
      s.media === null
        ? "Linux block-device inventory unavailable."
        : Object.keys(s.media).length +
            " USB or removable block devices visible to this Linux guest. Device presence alone cannot prove a transfer.",
    ),
    usbPanel(),
    rowsBox(
      "Device changes",
      ["Time UTC", "Device", "Model", "Observation"],
      s.devices.map((x) => row([mono(x.stamp), mono(x.label), e(x.model), tag(x.action)])),
      "No removable device observed yet.",
    ),
    rowsBox(
      "Paired inventory sources",
      ["Endpoint", "OS", "Last snapshot", "Files", "Status", ""],
      s.agents.map((x) =>
        row([
          e(x.name),
          e(x.os || "Unknown"),
          mono(x.stamp || "Awaiting import"),
          n(x.items || 0),
          flag(x.enabled, x.enabled ? "Paired" : "Revoked"),
          x.enabled && admin() ? vb("unpair:" + x.name, "Revoke") : "",
        ]),
      ),
      "Pair a Windows or Linux test device to compare signed file fingerprints.",
    ),
    pane(
      "Offline pairing",
      "Copy the exporter to your authorized device and run it on one test folder. Import the signed snapshot here. Filenames are pseudonymized. Transfer and identity are not inferred from matching hashes.",
      admin() ? actions(vb("import", "Import snapshot"), vb("help", "Exporter instructions")) : "",
    ),
  );
}
function reportPage() {
  const list = data.suite.scheduled;
  return (
    '<div class="stack vbottom">' +
    pane(
      "Redacted PDF summary",
      "Download counts and review status without paths, usernames, notes or fingerprints. The window ends now.",
      actions(vb("pdf:1", "Last 24 hours"), vb("pdf:7", "Last 7 days"), vb("pdf:30", "Last 30 days")),
    ) +
    (scope === "SANDBOX" && list.length
      ? rowsBox(
          "Scheduled reports",
          ["Day UTC", "Window", "File"],
          list.map((x) =>
            row([mono(x.stamp), x.period + " days", vb("pdf:" + x.period + ":" + x.id, "Download PDF")]),
          ),
          "",
        )
      : "") +
    "</div>"
  );
}
function auditRibbon() {
  const v = data.suite.audit_check;
  return (
    '<div class="vbottom">' +
    pane(
      "Audit integrity",
      v.ok === null
        ? "Verification pending."
        : v.ok
          ? n(v.n) + " records matched at the last check. Local HMAC chain only."
          : "Mismatch detected. " + (v.reason || "Preserve the evidence."),
    ) +
    "</div>"
  );
}

function settingsPage() {
  const s = data.suite,
    p = s.policy;
  const login = pane(
    s.user + "  /  " + fmt(s.role),
    "Department · " + s.dept + "   /   Authenticator " + (s.mfa ? "enabled" : "off"),
    actions(vb(s.mfa ? "mfaoff" : "mfa-start", s.mfa ? "Disable authenticator" : "Set up authenticator")),
  );
  if (!admin()) return login;
  return stack(
    '<div class="vgrid">' +
      login +
      pane(
        "Detection & recovery",
        "Rapid changes · " +
          p.burst +
          " files in 30 seconds. Version capture " +
          (p.versions ? "on" : "off") +
          ". Restricted staging " +
          (p.deny_restricted ? "blocked" : "requires approval") +
          ".",
        actions(vb("policy", "Edit policy", true), vb("decoy", "Create decoy")),
      ) +
      "</div>",
    rowsBox(
      "Local accounts",
      ["Account", "Role", "Department", "Authenticator", "Access", ""],
      s.users.map((x) =>
        row([
          e(x.username),
          tag(x.role),
          e(x.dept),
          flag(x.mfa, x.mfa ? "On" : "Off"),
          e(x.enabled ? "Active" : "Disabled"),
          x.enabled && x.role !== "ADMIN" ? vb("disable:" + x.username, "Disable") : "",
        ]),
      ),
      "",
      vb("account", "Add account"),
    ),
    pane(
      "Notification channels",
      "High and critical sandbox cases only. Voice is limited to critical cases. Alerts contain only case number and severity. Channels must be enabled before starting the console.",
      actions(
        ...Object.entries(s.channels).map(([k, on]) => flag(on, k + (on ? " · configured" : " · off"))),
        vb("channels", "Setup details"),
      ),
    ),
    rowsBox(
      "Notification history",
      ["UTC", "Case", "Severity", "Channel", "Status"],
      s.queue.map((x) => row([mono(x.stamp), "#" + x.cid, tag(x.priority), e(x.channel), tag(x.status)])),
      "No attempts. Lab examples are excluded.",
    ),
  );
}
function suitePage(k) {
  const f = {
    live: lView,
    risk: rView,
    health: health15Page,
    coverage: coverage11,
    inbox: inbox11,
    cases: casePage,
    signals: signalsPage,
    devices: devicesPage,
    approvals: approvalsPage,
    settings: settingsPage,
  }[k];
  return f ? f() : null;
}
function policyDialog() {
  const p = data.suite.policy;
  dialog(
    "Detection & handling policy",
    "<p>Changes apply to the next scan. Use comma-separated plain words. All times are based on a fixed UTC offset.</p>" +
      input("keywords", "Additional restricted keywords", p.keywords.join(", ")) +
      input("extension", "Suspicious suffixes", p.extension.join(", ")) +
      '<div class="vpair">' +
      input("burst", "Files changed in 30s", p.burst, "number") +
      input("access_limit", "Objects per active hour", p.access_limit, "number") +
      "</div>" +
      checkbox("after", "Flag sensitive changes outside work hours", p.after) +
      '<div class="vpair">' +
      input("start", "Start hour", p.start, "number") +
      input("end", "End hour", p.end, "number") +
      "</div>" +
      input("offset", "UTC offset in minutes · India +330", p.offset, "number") +
      input("departments", "Request departments · blank allows all analysts", p.departments.join(", ")) +
      choice(
        "report",
        "Automatic sandbox PDF (UTC)",
        [
          [0, "Off"],
          [1, "Daily"],
          [7, "Monday · last seven days"],
          [30, "First day of month · last 30 days"],
        ],
        p.report,
      ) +
      checkbox("bridge", "Sync TraceForge and Cyber Sentinel X local data read-only", p.bridge) +
      "<p>When enabled, this reads supported alert files from sibling project folders every six seconds. Imported metadata is retained in this database.</p>" +
      checkbox("versions", "Capture encrypted versions on this device", p.versions) +
      checkbox("deny_restricted", "Block restricted transfers inside this app", p.deny_restricted) +
      actions(vb("apply", "Save policy", true), button("close", "Cancel")),
  );
}
const work = (op, values = {}) => request("work", "POST", "", false, { op, ...values });
async function downloadX(url, name) {
  const original = token,
    blob = await request(url, "GET", "", true);
  if (!token || token !== original) return;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
function privateBox(title, secret, msg, more = "") {
  dialog(title, "<p>" + e(msg) + "</p>" + evidence("Private · shown once", secret) + more);
}
async function control([op, arg, extra]) {
  const session23=token;
  if (acting) return;
  const id = Number(arg);
  const confirm = {
    hold: [
      "Isolate file",
      "Move this protected file into the private sandbox/holds folder after verifying the version. The original path will become absent.",
    ],
    release: [
      "Release copy",
      "Write a verified copy to sandbox/restored. The held original remains in place.",
    ],
    restore: [
      "Restore copy",
      "Write a verified, uniquely named copy into sandbox/restored. Existing files are preserved.",
    ],
    approve: ["Approve transfer", "Copy this exact version to the external folder inside the local sandbox."],
    deny: ["Deny transfer", "Close this request without copying the file."],
    request: [
      "Request transfer",
      "Send the current fingerprint to the local approvals queue. Restricted files can be blocked by policy.",
    ],
    decoy: [
      "Create decoy",
      "Add one synthetic marker file to sandbox/protected. A change or removal triggers a critical case and any configured notifications.",
    ],
    disable: ["Disable account", "Revoke console access and existing sessions for this account."],
    unpair: [
      "Revoke pairing",
      "Reject future snapshots for this pairing. Past observations will be retained.",
    ],
  }[op];
  if (confirm && extra !== "confirmed") {
    const f = ["request", "hold"].includes(op) ? data.files.find((v) => v.id === id) : null;
    dialog(
      confirm[0],
      "<p>" +
        e(confirm[1]) +
        "</p>" +
        (f ? evidence("File", f.file_path) : arg ? evidence("Selection", arg) : "") +
        actions(button("close", "Cancel"), vb(op + ":" + (arg || "") + ":confirmed", confirm[0], true)),
    );
    return;
  }
  acting = true;
  generation++;
  try {
    let r;
    if (op === "case") return await showCase(id);
    if (op === "evidence") return await downloadX("case-pdf/" + id, "VaultSense-Case-" + id + ".pdf");
    if (op === "update")
      r = await work("case", { id, note: val("note"), assignee: val("owner"), action: val("outcome") });
    else if (op === "policy") return policyDialog();
    else if (op === "apply") {
      const policy = { ...data.suite.policy };
      for (const k of ["offset", "start", "end", "burst", "report", "access_limit"])
        policy[k] = Number(val(k));
      for (const k of ["keywords", "departments", "extension"])
        policy[k] = val(k)
          .split(",")
          .map((x) => x.trim())
          .filter(Boolean);
      for (const k of ["after", "versions", "deny_restricted", "bridge"]) policy[k] = $("#x" + k).checked;
      r = await work("policy", { policy });
    } else if (op === "account")
      return dialog(
        "Add account",
        input("name", "Account name") +
          input("dept", "Department", "General") +
          choice(
            "role",
            "Console role",
            [
              ["VIEWER", "Viewer · read only"],
              ["ANALYST", "Analyst · review, requests and reports"],
            ],
            "VIEWER",
          ) +
          actions(vb("createaccount", "Create account", true)),
      );
    else if (op === "createaccount") {
      r = await work("account", { name: val("name"), dept: val("dept"), role: val("role") });
      privateBox(
        "Account created",
        r.secret,
        "Give the code to the intended user privately. Each account can enroll an authenticator.",
      );
      await load();
      return;
    } else if (op === "mfa-start") {
      r = await work(op);
      return privateBox(
        "Set up authenticator",
        r.secret,
        "Enter this secret manually in your authenticator using six digits and a 30-second interval. Keep a private recovery copy. Losing the secret and device can lock you out.",
        input("otp", "Current six-digit code", "", "text", 'maxlength="6" inputmode="numeric"') +
          actions(vb("mfa-confirm", "Confirm setup", true)),
      );
    } else if (op === "mfaoff")
      return dialog(
        "Disable authenticator",
        input("otp", "Current six-digit code") + actions(vb("mfa-disable", "Disable", true)),
      );
    else if (["mfa-disable", "mfa-confirm"].includes(op)) r = await work(op, { otp: val("otp") });
    else if (op === "pair")
      return dialog(
        "Pair endpoint",
        "<p>Use a unique name. Run the exporter on an authorized test folder. An optional foreground watch mode refreshes signed snapshots.</p>" +
          input("name", "Endpoint name") +
          actions(vb("pairnew", "Generate pairing key", true)),
      );
    else if (op === "pairnew") {
      r = await work("pair", { name: val("name") });
      privateBox(
        "Pairing created",
        r.secret,
        "Save this secret privately for the exporter. Use the exact endpoint name you entered.",
      );
      await load();
      return;
    } else if (op === "agent") return await downloadX("exporter", "VaultSense_Endpoint.py");
    else if (op === "help")
      return dialog(
        "Signed inventory export",
        "<p>Use Python 3.10 or later on an authorized Windows or Linux test device. Replace the sample paths and paired name in this example.</p>" +
          evidence(
            "Example",
            "python VaultSense_Endpoint.py --host lab01 --folder ./demo --output snapshot.json",
          ) +
          "<p>Paste the pairing key into the hidden prompt. Use a new output file each time. Only the top level of the chosen folder is hashed. Use --removable to label an approved removable test folder. Import the result in Devices. For automatic updates, add --watch 60 and choose an output named lab01.vsx.json in a controlled folder synced to sandbox/feeds on the console host.</p>",
      );
    else if (op === "channels")
      return dialog(
        "Optional external alerts",
        "<p>Set the matching environment variables in a private launch session. The README lists all settings. Use an approved recipient. Provider charges can apply.</p>" +
          evidence("Email", "VSX_EMAIL=ON · SMTP over TLS") +
          evidence("Telegram", "VSX_TELEGRAM=ON · Bot token and chat ID") +
          evidence("Voice", "VSX_VOICE=ON · Twilio account and numbers") +
          "<p>Each case sends at most one notice per channel and priority. Submitted means the provider accepted the request.</p>",
      );
    else if (op === "paste")
      return dialog(
        "Check text privately",
        "<p>Paste test text yourself. Classification runs locally and does not save the sample or watch the clipboard.</p>" +
          '<textarea id="xtext" aria-label="Text to classify" maxlength="32000" spellcheck="false" rows="6"></textarea>' +
          actions(vb("classify", "Classify", true)),
      );
    else if (op === "classify") {
      r = await work("paste", { text: val("text") });
      $("#xtext").value = "";
      return dialog(
        "Text classification",
        tag(r.result) +
          evidence("Matched categories", r.reasons.join("\n")) +
          actions(vb("paste", "Check another sample")),
      );
    } else if (op === "import")
      return dialog(
        "Import local evidence",
        "<p>Choose a sanitized JSON or JSONL export up to 256 KiB. Signed inventory files are detected automatically. Records need a UTC timestamp and event type.</p>" +
          choice(
            "source",
            "Event source",
            ["TraceForge", "Cyber Sentinel X", "Endpoint audit", "Cloud audit"].map((k) => [k, k]),
            "TraceForge",
          ) +
          input("file", "Event file", "", "file", 'accept=".json,.jsonl,.ndjson"') +
          actions(vb("ingest", "Import", true)),
      );
    else if (op === "ingest") {
      const file = $("#xfile").files[0];
      if (!file || file.size > 262144) throw Error("Choose a file up to 256 KiB.");
      r = await work("import", { source: val("source"), data: await file.text() });
    } else if (op === "pdf") {
      await downloadX(
        "report-pdf/" + id + "?scope=" + scope + (extra ? "&saved=" + Number(extra) : ""),
        "VaultSense-" + scope + "-" + id + "d.pdf",
      );
      return;
    } else if (["disable", "unpair"].includes(op)) r = await work(op, { name: arg });
    else if (["hold", "request"].includes(op))
      r = await work(op, { id, digest: data.files.find((x) => x.id === id).sha256 });
    else r = await work(op, { id: Number.isFinite(id) ? id : 0 });
    if (op === "restore" && r.proof23) {
      if (session23 !== token) return;
      const receipt=r.proof23;
      dialog(receipt.copy==="MATCH"?"Restored copy verified":"Review restored copy",
          "<p>VaultSense wrote a separate copy and checked it against the encrypted version. The original stays in place.</p>"+
          compare23(receipt)+actions(button("close","Done","shield","primary")));
      $("#details").scrollTop=0;
      await load();
      return;
    }
    $("#details").close();
    await load();
    toast(r.result || "Done");
  } catch (err) {
    if ($("#details").open) {
      let box = $("#formerr");
      if (!box) {
        box = document.createElement("p");
        box.id = "formerr";
        box.setAttribute("role", "alert");
        $("#detailin").append(box);
      }
      box.textContent = err.message;
      box.scrollIntoView({ block: "nearest" });
    } else toast(err.message, true);
  } finally {
    acting = false;
  }
}
$("#details").addEventListener("close", () => $("#detailin").replaceChildren());
