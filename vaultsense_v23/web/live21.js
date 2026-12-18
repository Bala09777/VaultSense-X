"use strict";
let lState = { tab: "timeline", focus: false, desktop: false, cursor: 0 };
const lBtn = (cmd, title, icon = "", primary = false) =>
  button("l21:" + cmd, title, icon, primary ? "primary" : "");
const lOcrFile = (v) => /\.(jpg|jpeg|png|pdf)$/i.test(v.file_path);
const lSrc = {
  WATCH: "File watch",
  POLL: "Auto poll",
  STARTUP: "Startup",
  MANUAL: "Manual",
  UNKNOWN: "Unknown",
  ACTION: "App action",
  OCR: "OCR",
};
const lTime = (s) => mono(s.slice(5, 10) + " · " + s.slice(11));
function lTools() {
  return (
    (admin() ? lBtn("probe", "Test monitor", "flask") : "") +
    lBtn("desktop", lState.desktop ? "Popups on" : "Enable popups", "desktop") +
    (admin() ? button("scan", "Scan now", "scan", "primary") : button("refresh", "Refresh", "refresh"))
  );
}
function lView() {
  const s = data.live21;
  if (!s) return rEmpty("Reading activity", "Loading sandbox events…");
  const tabs = {
    timeline: "Timeline",
    trace22: "Attribution",
    feedback: "Feedback",
    ...(admin() ? { ocr: "Image & PDF", outbox: "Delivery" } : {}),
    drills: "Recovery tests",
  };
  if (!(lState.tab in tabs)) lState.tab = "timeline";
  const nav = Object.entries(tabs)
    .map(
      ([k, t]) =>
        `<button type="button" data-action="l21:tab:${k}" aria-pressed="${k === lState.tab}">${t}</button>`,
    )
    .join("");
  const renderTab = {
    timeline: lTimeline,
    trace22: tView,
    feedback: lFeedback,
    ocr: lImages,
    outbox: lOutbox,
    drills: lDrills,
  };
  return `<div class="r20 live21"><div class="r-select r-tabs" role="group" aria-label="Monitor tools">${nav}</div>${renderTab[lState.tab](s)}</div>`;
}
function lRows(title, cols, rows, empty, tools = "") {
  const labeled = rows.map((r) => {
    let index = 0;
    return r.replaceAll("<td>", () => '<td data-col="' + e(cols[index++] || "Action") + '">');
  });
  return rowsBox(title, cols, labeled, empty, tools);
}
function lTimeline(s) {
  const last = s.runs.find((r) => r.trigger === "MANUAL");
  const ready = s.drills[0];
  const metrics = [
    ["pulse", "Auto detected", s.auto, "Sandbox events · last 10 min"],
    [
      "scan",
      "Manual scan",
      last ? last.changes : "—",
      last
        ? (last.partial ? "Partial scan · " : "New events · ") + last.stamp.slice(11)
        : "No manual scan recorded",
    ],
    ["folder", "Inventory", data.monitor.seen, "Files checked · both folders"],
    [
      "shield",
      "Restore check",
      ready ? fmt(ready.state) : "Waiting",
      ready ? ready.stamp : "First test pending",
    ],
  ];
  const cards = metrics
    .map(
      ([icon, title, value, detail]) =>
        `<div class="card r-stat"><span>${ico(icon)}${title}</span><strong>${e(value)}</strong><small>${e(detail)}</small></div>`,
    )
    .join("");
  const hint =
    last && !last.partial && !last.changes
      ? `<div class="l-hint">${ico("info")}<span>Last manual scan found no new sandbox changes. Check the Source column below to see which scan first recorded each event.</span></div>`
      : "";
  const rows = s.events.map((x) =>
    row(
      [
        lTime(x.stamp),
        pathCell(x.path, "l21:journey:" + x.fid + ":" + x.id),
        tag(x.kind),
        tActor(x, true),
        rLabel(lSrc[x.trigger], ["WATCH", "POLL"].includes(x.trigger) ? "" : "muted"),
        x.rules.map((a) => rLabel(a.rule, a.severity === "CRITICAL" ? "red" : "gold")).join(" ") || "—",
        lBtn("journey:" + x.fid + ":" + x.id, "Journey", "history"),
      ],
      "l21:journey:" + x.fid + ":" + x.id,
    ),
  );
  const scans = s.runs.map((x) =>
    row([
      lTime(x.stamp),
      e(lSrc[x.trigger]),
      n(x.seen),
      n(x.changes),
      n(x.alerts),
      n(x.examples),
      mono(x.elapsed + " ms"),
      tag(x.partial ? "INCOMPLETE" : "SUCCESS"),
    ]),
  );
  return (
    `<div class="r-metrics">${cards}</div>${hint}` +
    lRows(
      "File activity",
      ["UTC", "Path", "Event", "Account · app", "Source", "Rules", "Trace"],
      rows,
      "Waiting for a change under protected/ or external/.",
      link("go:activity", "Search activity"),
    ) +
    `<p class="l-note">Latest 60 local events. Unknown means no scan source was recorded, including events before v2.1. Lab examples stay separate.</p>` +
    lRows(
      "Recent scans",
      ["UTC", "Source", "Files", "Events", "Alerts", "Lab events", "Time", "Result"],
      scans,
      "Waiting for a scan.",
    ) +
    `<p class="l-note">Files include both folders. Events and alerts count My sandbox only. Quiet background checks are omitted.</p>`
  );
}
function lJourney(x, selectedId) {
  const current = x.events[0];
  const line = x.events
    .map((ev) => {
      const records = ev.observations
        .map(
          (o) =>
            `<p class="l-person"><b>${e(o.actor || "Unknown account")}</b> · ${e(o.process || "Unknown app")} · ${e(o.kind)}<br>${e(o.stamp)} UTC · ${e(o.basis)}</p>`,
        )
        .join("");
      return `<li id="trace-event-${Number(ev.id)}" class="${selectedId === ev.id ? "t-chosen" : ""}"><div class="actions">${tag(ev.kind)}${rLabel(lSrc[ev.trigger])}${mono(ev.stamp + " UTC")}</div>
        <p>${ico("nodes")} ${e(ev.host || "Device unknown")} · Event #${Number(ev.id)}</p>${tEvidence(ev)}
    <p>${e(fmt(ev.label))} · SHA-256 ${mono(ev.digest.slice(0, 14))}${ev.prior && ev.prior !== ev.digest ? " · changed from " + mono(ev.prior.slice(0, 14)) : ""}</p>
    ${ev.rules.map((a) => `<div class="actions">${rLabel(a.rule, "gold")}<span>${e(a.title)}</span>${a.choice ? tag(a.choice) : ""}${a.cid ? lBtn("case:" + a.cid, "Case #" + a.cid) : ""}${lBtn("review:" + a.id, "Feedback")}</div>`).join("")}
    ${records ? "<p>Imported audit leads · Review independently</p>" + records : ""}</li>`;
    })
    .join("");
  const related = x.matches
    .map(
      (v) =>
        `<li>${lTime(v.stamp)} · ${e(fmt(v.kind))} · ${mono(v.digest.slice(0, 14))} · ${link("l21:journey:" + v.fid, v.path)}</li>`,
    )
    .join("");
  const receipts = x.transfers
    .map(
      (v) =>
        "<li>" +
        tag(v.state) +
        " " +
        mono("#" + v.id + " · " + v.stamp) +
        "<p>Requested by " +
        e(v.requester) +
        " · Decision by " +
        e(v.decision || "Pending") +
        "</p>" +
        "<p>" +
        e(v.source) +
        (v.destination ? " → " + e(v.destination) : "") +
        "</p></li>",
    )
    .join("");
  dialog(
    "File journey",
    evidence("Sandbox path", current.path) +
      "<p>Latest 60 observations, newest first. Check the evidence source before assigning an account.</p>" +
      '<ol class="l-trail">' +
      line +
      "</ol><h3>Same bytes at other paths</h3>" +
      (related
        ? '<p>These matches cannot establish copy direction.</p><ol class="l-trail">' + related + "</ol>"
        : "<p>No matching path found in the recorded history.</p>") +
      (receipts ? '<h3>VaultSense transfer records</h3><ol class="l-trail">' + receipts + "</ol>" : "") +
      actions(lBtn("auditHelp", "How to match accounts", "user"), button("close", "Close")),
  );
  $("#details").scrollTop = 0;
  if (selectedId && selectedId !== current.id)
    document.getElementById("trace-event-" + selectedId)?.scrollIntoView({ block: "start" });
}
function lFeedback(s) {
  const all = s.events.flatMap((x) => x.rules.map((a) => ({ ...a, path: x.path, fid: x.fid })));
  const matches = all.filter(
    (a) =>
      ["EXPECTED", "FALSE_POSITIVE"].includes(a.choice) && a.original !== a.id && a.severity !== "CRITICAL",
  );
  const rows = all
    .filter((a) => !lState.focus || !matches.includes(a))
    .map((a) =>
      row([
        pathCell(a.path, "l21:journey:" + a.fid),
        mono(a.rule),
        tag(a.severity),
        a.choice ? tag(a.choice) + (a.original !== a.id ? " · Match" : "") : "Unreviewed",
        lBtn("review:" + a.id, "Review"),
      ]),
    );
  return (
    rCard(
      "log",
      "Analyst feedback",
      "<p>Feedback applies to one path, SHA-256 and rule. Focus mode folds repeat false positives and expected activity in this view. Critical findings stay visible. Alerts, notifications and approval rules stay active.</p>" +
        actions(
          lBtn("focus", lState.focus ? "Show all" : "Focus on new findings", "scan"),
          rLabel(matches.length + (lState.focus ? " folded" : " repeats")),
        ),
    ) +
    lRows(
      "Recent findings",
      ["Path", "Rule", "Priority", "Feedback", "Decision"],
      rows,
      "No matching findings in the latest 60 events.",
    ) +
    lRows(
      "Saved reviews",
      ["UTC", "Path", "Rule", "Decision", "Reviewer", ""],
      s.feedback.map((a) =>
        row([
          lTime(a.stamp),
          pathCell(a.path, "l21:journey:" + a.fid),
          mono(a.rule),
          tag(a.choice),
          e(a.actor),
          lBtn("review:" + a.aid, "Change"),
        ]),
      ),
      "No feedback recorded.",
    )
  );
}
function lImages(s) {
  const ready = s.ocr.engine,
    docs = s.ocr.pdf;
  const files = data.files.filter(lOcrFile);
  const rows = files.map((x) =>
    row([
      pathCell(x.file_path, "l21:journey:" + x.id),
      mono(bytes(x.file_size)),
      tag(x.classification),
      ready && (docs || !x.file_path.toLowerCase().endsWith(".pdf"))
        ? lBtn("ocr:" + x.id, "Read with OCR", "scan")
        : rLabel("Tool needed", "gold"),
    ]),
  );
  return (
    rCard(
      "scan",
      "Local text recognition",
      "<p>Select a trusted image or a single scanned PDF page. English OCR runs on demand. The monitor saves categories, page details and a file fingerprint. Review the original if text is unclear.</p>" +
        actions(
          rLabel(ready ? "Tesseract installed" : "Tesseract missing", ready ? "" : "gold"),
          rLabel(docs ? "PDF renderer installed" : "PDF renderer missing", docs ? "" : "gold"),
          lBtn("ocrHelp", "Setup help", "info"),
        ),
    ) +
    lRows(
      "PNG, JPEG and PDF",
      ["File", "Size", "Class", "Action"],
      rows,
      "Add a trusted test image or PDF to a monitored folder.",
    ) +
    lRows(
      "Page checks",
      ["UTC", "File", "Page", "Page class", "Version"],
      s.ocr.runs.map((x) =>
        row([
          lTime(x.stamp),
          pathCell(x.path, "l21:journey:" + x.fid),
          n(x.page),
          tag(x.label),
          x.current ? "Current" : "Earlier",
        ]),
      ),
      "No pages read yet.",
    )
  );
}
function lOutbox(s) {
  const channels = Object.entries(data.suite.channels).map(([name, on]) =>
    rLabel(name + (on ? " enabled" : " off"), on ? "" : "muted"),
  );
  const stat = (x) => (x === "SUBMITTED" ? rLabel("Submitted") : tag(x));
  const jobs = s.outbox.jobs.map((j) =>
    row([
      lTime(j.stamp),
      e(j.channel),
      e(fmt(j.kind) + " #" + j.subject),
      tag(j.priority),
      stat(j.status),
      n(j.attempts),
      j.status === "FAILED" && !j.closed && j.attempts < 3 && data.suite.channels[j.channel]
        ? lBtn("retry:" + j.kind + ":" + j.job + ":" + j.channel, "Retry")
        : "—",
    ]),
  );
  return (
    rCard(
      "desktop",
      "Notification channels",
      "<p>Submitted means the provider accepted the request. Recipient delivery is unconfirmed. Only an admin can retry failures. Attempt counts start at v2.1.</p>" +
        actions(...channels),
    ) +
    lRows(
      "Latest notifications",
      ["UTC", "Channel", "Item", "Priority", "Status", "Attempts", "Action"],
      jobs,
      "No notifications queued. Outbound providers are optional.",
    ) +
    lRows(
      "Attempt history",
      ["UTC", "Channel", "Item", "Priority", "Result"],
      s.outbox.history.map((j) =>
        row([
          lTime(j.stamp),
          e(j.channel),
          e(fmt(j.kind) + " #" + j.subject),
          tag(j.priority),
          stat(j.status),
        ]),
      ),
      "No provider attempts in v2.1.",
    )
  );
}
function lDrills(s) {
  const x = s.drills[0];
  const controls = admin()
    ? '<div class="r-select">' +
      [
        [1, "Daily"],
        [7, "Weekly"],
        [0, "Off"],
      ]
        .map(([k, t]) => `<button aria-pressed="${k === s.days}" data-action="l21:days:${k}">${t}</button>`)
        .join("") +
      "</div><p>" +
      e(
        !s.days
          ? "Schedule paused"
          : s.due
            ? "Next check due " + s.due + " UTC"
            : "Next check due while the monitor runs",
      ) +
      "</p>"
    : "";
  return (
    rCard(
      "shield",
      "Recovery test",
      "<p>Decrypt and verify each current protected version in memory. Original files stay in place. The next due check runs when VaultSense is open.</p>" +
        controls +
        actions(
          admin() ? lBtn("drill", "Test now", "shield", true) : "",
          admin() ? btn23("copies", "Check restored copies", "history") : "",
          link("go:coverage", "Review coverage"),
        ),
      x ? tag(x.state) : "",
    ) +
    lRows(
      "Test history",
      ["UTC", "Trigger", "Verified", "State", "Result"],
      s.drills.map((d) =>
        row([
          lTime(d.stamp),
          e(fmt(d.origin)),
          n(d.files),
          tag(d.state),
          '<div class="l-result">' + e(d.detail) + "</div>",
        ]),
      ),
      "First test pending.",
    )
  );
}

let lPolling = false;
document.addEventListener("vault:locked", () => {
  lState = { tab: "timeline", focus: false, desktop: false, cursor: 0 };
});
async function lDesktop() {
  const session = token;
  if (lState.desktop) {
    lState.desktop = false;
    render();
    toast("Desktop popups off");
    return;
  }
  if (!("Notification" in window) || !isSecureContext) {
    toast("Desktop notifications unavailable. In-app alerts remain active.", true);
    return;
  }
  try {
    if (Notification.permission !== "granted" && (await Notification.requestPermission()) !== "granted") {
      toast("Desktop permission unavailable. In-app alerts remain active.", true);
      return;
    }
    const start = await request("pulse");
    if (!session || session !== token) return;
    const welcome = new Notification("VaultSense X", {
      body: "Desktop alerts enabled for this session.",
      tag: "vsx-ready",
      silent: true,
    });
    welcome.onerror = () => {
      if (token === session) {
        lState.desktop = false;
        render();
        toast("Desktop delivery unavailable. In-app alerts remain active.", true);
      }
    };
    lState.cursor = start.cursor;
    lState.desktop = true;
    render();
    toast("Popups on for this signed-in tab");
  } catch (err) {
    toast("Could not enable desktop notifications.", true);
  }
}
async function lPoll() {
  if (lPolling || !token || !lState.desktop) return;
  lPolling = true;
  const session = token;
  try {
    const v = await request("pulse?after=" + lState.cursor);
    if (!lState.desktop || session !== token) return;
    lState.cursor = v.cursor;
    if (!(v.high || v.critical)) return;
    try {
      if (Notification.permission !== "granted") throw Error();
      const note = new Notification("VaultSense X · " + (v.critical ? "Critical" : "High"), {
        body: "New sandbox findings. Open Alerts to review.",
        tag: "vsx-local",
        silent: true,
      });
      note.onerror = () => {
        if (token === session) {
          lState.desktop = false;
          render();
          toast("Desktop notification failed. Review Alerts.", true);
        }
      };
      note.onclick = () => {
        window.focus();
        note.close();
        if (session === token) {
          $("#details").close();
          scope = $("#scope").value = "SANDBOX";
          go("alerts");
          load();
        }
      };
    } catch (err) {
      lState.desktop = false;
      toast("Desktop alerts unavailable. Review Alerts.", true);
    }
  } catch (err) {
    /* A disconnected console retries on its next pulse. */
  } finally {
    lPolling = false;
  }
}
setInterval(lPoll, 6000);
async function lAction([cmd, arg, b, c]) {
  if (!token || !data || !reviewer()) return;
  const session = token;
  if (cmd === "tab") {
    lState.tab = arg;
    drawBody();
    return;
  }
  if (cmd === "focus") {
    lState.focus = !lState.focus;
    drawBody();
    return;
  }
  if (cmd === "desktop") return lDesktop();
  if (acting) {
    toast("The previous check is still running. Please wait.");
    return;
  }
  if (cmd === "case") return showCase(Number(arg));
  if (cmd === "auditHelp") return tHelp();
  if (cmd === "filter22" && Object.hasOwn(tFilters, arg)) {
    tFilter = arg;
    drawBody();
    return;
  }
  if (cmd === "ocrHelp") {
    dialog(
      "Optional local OCR",
      "<p>On Kali, install these optional packages from your configured system repositories if needed. OCR uses a single worker and reads one English page at a time.</p>" +
        evidence("Kali package command", "apt install tesseract-ocr tesseract-ocr-eng poppler-utils") +
        actions(button("close", "Close")),
    );
    return;
  }
  if (cmd === "review") {
    dialog(
      "Finding #" + Number(arg),
      "<p>Save a review for this exact path, fingerprint and rule. Expected activity and false positives can be grouped in Feedback. Existing case status and enforcement are unchanged.</p>" +
        actions(
          lBtn("choice:" + arg + ":CONFIRMED", "Confirmed", "shield"),
          lBtn("choice:" + arg + ":EXPECTED", "Expected activity"),
          lBtn("choice:" + arg + ":FALSE_POSITIVE", "False positive"),
          lBtn("choice:" + arg + ":RESET", "Clear feedback"),
        ),
    );
    return;
  }
  if (cmd === "retry" && admin()) {
    dialog(
      "Retry notification",
      "<p>Send another request through " +
        e(c) +
        " for this failed item. A previous request may have reached the provider. Charges may apply.</p>" +
        actions(
          button("close", "Cancel"),
          lBtn("send:" + arg + ":" + b + ":" + c, "Queue retry", "refresh", true),
        ),
    );
    return;
  }
  if (cmd === "ocr" && admin()) {
    const f = data.files.find((x) => x.id === Number(arg) && x.origin === "SANDBOX");
    if (!f) return;
    dialog(
      "Local OCR",
      evidence("File", f.file_path) +
        "<p>Use a trusted document. Page categories can raise a finding under your current notification settings. Extracted text is discarded.</p>" +
        (/\.pdf$/i.test(f.file_path)
          ? input("ocrpage", "Page from 1 to 30", "1", "number", 'min="1" max="30"')
          : "") +
        actions(button("close", "Cancel"), lBtn("read:" + arg + ":" + f.sha256, "Read page", "scan", true)),
    );
    return;
  }
  acting = true;
  generation++;
  loading = false;
  try {
    if (cmd === "journey") {
      const v = await request("journey/" + Number(arg));
      if (token === session) lJourney(v, Number(b));
      return;
    }
    if (cmd === "probe22" && admin()) {
      toast("Checking a temporary writer and transfer…");
      const result = await work("probe22");
      if (token === session && page === "live") {
        $("#toast").hidden = true;
        tResult(result);
      }
      return;
    }
    if (cmd === "probe") {
      toast("Starting a temporary monitor test…");
      const v = await work("probe21");
      if (token !== session) return;
      dialog(
        v.ok ? "Monitor test passed" : "Monitor test needs review",
        "<p>One synthetic file was created in a temporary project. This test leaves your folders and case history unchanged.</p>" +
          facts([
            ["First observed by", lSrc[v.trigger]],
            ["Time to observation", v.seconds + " s"],
            ["Rules", v.rules.join(" · ")],
            ["New events on a second scan", v.extra],
          ]) +
          "<p>A repeat scan can report zero because the background monitor already recorded the file.</p>" +
          actions(button("close", "Done", "shield", "primary")),
      );
      return;
    }
    const jobs = {
      choice: ["feedback21", { id: Number(arg), choice: b }],
      days: ["schedule21", { days: Number(arg) }],
      drill: ["drill21", {}],
      send: ["retry21", { kind: arg, id: Number(b), channel: c }],
      read: ["ocr21", { id: Number(arg), digest: b, page: Number($("#xocrpage")?.value || 1) }],
    };
    if (!Object.hasOwn(jobs, cmd)) return;
    $("#details").close();
    if (cmd === "read") toast("Reading one page locally…");
    const v = await work(...jobs[cmd]);
    if (token !== session) return;
    await load();
    if (token !== session) return;
    if (cmd === "read")
      dialog(
        "OCR result",
        actions(tag(v.label), rLabel("Page " + Number(v.page))) +
          evidence("Categories", v.hits.join(" · ")) +
          "<p>OCR can miss text. Check the document before making a decision.</p>" +
          actions(lBtn("journey:" + v.fid, "File journey", "history"), button("close", "Close")),
      );
    else toast(v.result, v.state && v.state !== "PASSED");
  } catch (err) {
    if (session === token)
      dialog(
        "Check this action",
        "<p>" +
          e(err.message) +
          "</p>" +
          actions(cmd === "read" ? lBtn("ocrHelp", "Setup help") : "", button("close", "Close")),
      );
  } finally {
    acting = false;
  }
}
