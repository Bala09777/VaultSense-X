"use strict";
Object.assign(tones, {
  VERIFIED: "green",
  RECENT: "green",
  APPROVED: "green",
  PARTIAL: "gold",
  STALE: "gold",
  MISSING: "red",
  DUE: "gold",
  REVOKED: "red",
  CLOCK: "red",
  "HASH ONLY": "gold",
  DISMISSED: "violet",
  PENDING: "blue",
});
const state11 = () => data.suite.guard;
const proBtn = (op, label, icon = "", em = false) =>
  button("pro:" + op, label, icon, em ? "primary" : "");
function summary11() {
  if (scope !== "SANDBOX") return "";
  const g = state11();
  return (
    '<div class="strip11">' +
    ico("shield") +
    "<strong>" +
    n(g.checked) +
    " / " +
    n(g.total) +
    " verified</strong><span>" +
    n(g.hashed) +
    " hash only</span>" +
    (g.uncertain ? tag("INCOMPLETE") : "") +
    "<div>" +
    link("go:coverage", "Coverage") +
    (reviewer() ? link("go:inbox", "Review queue (" + g.open + ")") : "") +
    "</div></div>"
  );
}
function coverage11() {
  const g = state11(),
    p = g.settings,
    mail = g.mail || {};
  const disabled = !admin() || data.suite.policy.versions ? "" : " Automatic versioning is off.";
  const notes = g.uncertain
    ? "The scanner reports gaps. These figures cover inventoried files only."
    : "This count covers the latest version of each inventoried file.";
  const pct = g.percent == null ? "—" : g.percent + "%";
  const top =
    '<section class="card hero11"><div><span class="label">Verified in the last 24 hours</span><div class="rate11">' +
    pct +
    '</div><progress max="' +
    (g.total || 1) +
    '" value="' +
    g.checked +
    '" aria-label="Verified current versions"></progress><p>' +
    e(notes + disabled) +
    "</p></div><dl>" +
    [
      ["Current files", g.total],
      ["Encrypted copies", g.saved],
      ["Verified copies", g.checked],
      ["Hash only", g.hashed],
    ]
      .map(([l, k]) => "<dt>" + l + "</dt><dd>" + n(k) + "</dd>")
      .join("") +
    "</dl></section>";
  const warnings = (g.errors || []).map((s) => '<div class="banner warn">' + e(s) + "</div>").join("");
  const items = rowsBox(
    "Files to check",
    ["Protected file", "Class", "Content", "Version", "Last check · UTC"],
    g.problems.map((x) =>
      row([mono(x.path), tag(x.classification), tag(x.coverage), tag(x.status), mono(x.checked || "—")]),
    ),
    g.total
      ? "Every current version was verified and its source was readable as text."
      : "Add a sample to sandbox/protected to measure coverage.",
  );
  const extra = reviewer()
    ? '<div class="pair11">' +
      pane(
        "Mail attachments",
        !p.mail
          ? "Off. Enable sample review in Controls to inspect supplied .eml attachments locally."
          : !mail.enabled
            ? "Waiting for the next background check."
            : n(mail.messages) +
              (mail.messages === 1 ? " sample · " : " samples · ") +
              n(mail.parts) +
              (mail.parts === 1 ? " attachment · " : " attachments · ") +
              n(mail.flagged) +
              " flagged · " +
              n(mail.skipped) +
              " partial or skipped · " +
              n(mail.problems) +
              " current input issues. Use sandbox/feeds/mail.",
        actions(link("go:inbox", "Review findings")),
      ) +
      pane(
        "Removable storage",
        p.usb
          ? "Read-only checks cover direct files in VaultSense-Review on supported mounts."
          : "Device inventory only. Review of files on removable media is off.",
        actions(link("go:devices", "Inspect devices")),
      ) +
      "</div>"
    : "";
  const tools = admin()
    ? pane(
        "Document tracking",
        "Select a protected PDF in Files to create a visibly marked copy. Look up its ID here.",
        actions(link("go:files", "Open files"), proBtn("find", "Look up ID")),
      )
    : "";
  return stack(
    warnings,
    top,
    items,
    extra,
    tools,
    pane(
      "What verification checks",
      "VaultSense decrypts a stored version and compares its SHA-256 hash with the original. A verified backup can still contain unreadable or image-only content. Test a full recovery in Recovery.",
      actions(link("go:recovery", "Recovery")),
    ),
  );
}
function inbox11() {
  const g = state11(),
    totals = g.reviews_total,
    count = (state) => totals.find((x) => x.state === state)?.n || 0;
  const cards =
    '<div class="grid kpis">' +
    ["OPEN", "INVESTIGATING", "RESOLVED", "DISMISSED"]
      .map((key, i) =>
        kpi(
          "inbox",
          fmt(key),
          count(key),
          "All review items",
          ["log", "scan", "shield", "close"][i],
          ["gold", "blue", "green", "violet"][i],
        ),
      )
      .join("") +
    "</div>";
  const list = rowsBox(
    "Evidence for review",
    ["ID", "Observed UTC", "Source", "Finding", "Priority", "State", ""],
    g.reviews.map((x) =>
      row([
        mono("#" + x.id),
        mono(x.observed),
        e(x.channel),
        e(x.title),
        tag(x.level),
        tag(x.state),
        proBtn("review:" + x.id, "Review"),
      ]),
    ),
    "The queue is empty. Standard file alerts are listed under Alerts.",
  );
  return stack(
    cards,
    list,
    admin()
      ? rowsBox(
          "Review notifications",
          ["Time UTC", "Item", "Channel", "Status"],
          g.notices.map((x) => row([mono(x.stamp), mono("#" + x.issue), e(x.channel), tag(x.state)])),
          "Sending requires an enabled channel and the review notification control. Open the queue locally for details.",
        )
      : "",
  );
}
function usbPanel() {
  const g = state11();
  return (
    rowsBox(
      "Media review",
      ["Device", "Device ID", "Approval", "Folder check", ""],
      g.usb.map((x) =>
        row([
          e(x.name + " · " + x.model),
          mono(x.key ? x.key.slice(0, 10) : "Unavailable"),
          tag(x.state),
          e(x.results.join(" / ")),
          admin() && /^[0-9a-f]{64}$/.test(x.key)
            ? proBtn(
                "device:" + x.key + ":" + (x.state === "APPROVED" ? "REVOKED" : "APPROVED"),
                x.state === "APPROVED" ? "Revoke" : "Approve",
              )
            : "",
        ]),
      ),
      g.errors.includes("Removable inventory unavailable")
        ? "Removable inventory unavailable."
        : "No guest-visible removable media in the latest inventory.",
      admin() ? link("pro:options", "Controls") : "",
    ) +
    rowsBox(
      "Endpoint freshness",
      ["Source", "Last receipt UTC", "Reported UTC", "Skipped", "Status"],
      g.fleet.map((x) =>
        row([e(x.name), mono(x.received || "—"), mono(x.stamp || "—"), n(x.skipped || 0), tag(x.health)]),
      ),
      "Waiting for a paired source. A stale signed report needs investigation.",
    )
  );
}
function coverageRecovery() {
  if (!admin()) return "";
  const g = state11(),
    id = Number(data.recovery.selected) || 0;
  return stack(
    pane(
      "Recover a set of files",
      "Choose the current inventory or the selected baseline. Each file must have a matching encrypted version. Recovery creates new copies in a private folder.",
      actions(
        proBtn("set:0", "Current files", "folder"),
        id ? proBtn("set:" + id, "Baseline #" + id, "history", true) : "",
      ),
    ),
    rowsBox(
      "Recent recovery checks",
      ["Time UTC", "Action", "Files", "Result or output"],
      g.drills.map((x) =>
        row([
          mono(x.stamp),
          e({ bulk: "Restore", bundle: "Bundle", drill: "Test" }[x.kind]),
          n(x.files),
          mono(x.detail),
        ]),
      ),
      "Test a recovery set to see its result here.",
    ),
  );
}
function options11() {
  const p = state11().settings;
  dialog(
    "Coverage controls",
    "<p>Use approved test data. These settings apply to the local console and sandbox.</p>" +
      checkbox("usb", "Review files in VaultSense-Review on eligible USB mounts", p.usb) +
      checkbox("mail", "Check supplied .eml attachments in sandbox/feeds/mail", p.mail) +
      checkbox("strict_review", "Require a different person to approve transfers", p.strict_review) +
      checkbox("guard_copy", "Limit copying file evidence in this browser view", p.guard_copy) +
      checkbox("notify", "Send redacted high-priority review IDs using configured channels", p.notify) +
      input("stale", "Signed report age limit in minutes", p.stale, "number", 'min="2" max="1440"') +
      "<p>Device approval records a decision. It cannot block USB access. Copy controls only apply to selected evidence in this interface.</p>" +
      actions(button("close", "Cancel"), proBtn("save-options", "Save controls", "shield", true)),
  );
}
const phrase11 = (k, l) =>
  input(k, l, "", "password", 'autocomplete="new-password" minlength="14" maxlength="256"');
async function proAction([op, arg, extra]) {
  if (acting) return;
  const id = Number(arg) || 0;
  const g = state11();
  if (op === "options") return options11();
  if (op === "find")
    return dialog(
      "Find marked PDF",
      input("code11", "Document ID", "", "text", 'placeholder="VSX-…"') +
        actions(proBtn("lookup", "Find source", "scan", true)),
    );
  if (op === "device")
    return dialog(
      "Record device decision",
      "<p>Save " +
        e(extra.toLowerCase()) +
        " status for this device ID. Operating-system access stays unchanged.</p>" +
        evidence("Device ID", arg.slice(0, 10)) +
        actions(
          button("close", "Cancel"),
          proBtn("confirm-device:" + arg + ":" + extra, "Confirm", "shield", true),
        ),
    );
  if (op === "set")
    return dialog(
      id ? "Baseline #" + id : "Current protected files",
      "<p>Test decrypts and checks every version in memory. Restore writes new, indexed plaintext copies and an inventory. Export creates an encrypted file that you can take offline.</p>" +
        actions(
          proBtn("drill:" + id, "Test recovery", "shield", true),
          proBtn("confirm-bulk:" + id, "Restore copies", "folder"),
          proBtn("export:" + id, "Export bundle", "lock"),
        ),
    );
  if (op === "confirm-bulk")
    return dialog(
      "Restore new copies",
      "<p>Write decrypted copies to a new directory in sandbox/restored. Keep this folder private. Live files stay in place.</p>" +
        actions(button("close", "Cancel"), proBtn("bulk:" + id, "Restore set", "history", true)),
    );
  if (op === "export")
    return dialog(
      "Create encrypted bundle",
      "<p>Use a unique passphrase of 14–256 characters. Keep it separately. A lost passphrase cannot be recovered. Move the verified bundle from sandbox/offline to independent storage.</p>" +
        phrase11("phrase", "New passphrase") +
        phrase11("repeat", "Repeat passphrase") +
        actions(button("close", "Cancel"), proBtn("bundle:" + id, "Encrypt and verify", "lock", true)),
    );
  if (op === "review") {
    const item = g.reviews.find((x) => x.id === id);
    if (!item) return toast("Refresh the queue.", true);
    return dialog(
      "Review #" + id + " · " + item.title,
      facts([
        ["Source", item.channel],
        ["Observed", item.observed + " UTC"],
        ["Priority", item.level],
        ["Reviewed by", item.actor || "Unassigned"],
      ]) +
        evidence("Observation", item.detail) +
        "<p>" +
        e(item.action) +
        "</p>" +
        choice(
          "update11",
          "State",
          ["OPEN", "INVESTIGATING", "RESOLVED", "DISMISSED"].map((y) => [y, fmt(y)]),
          item.state,
        ) +
        input("note11", "Review note", item.note || "", "text", 'maxlength="350"') +
        actions(proBtn("resolve:" + id, "Save review", "shield", true)),
    );
  }
  acting = true;
  generation++;
  try {
    let result;
    if (op === "save-options") {
      const settings = { stale: Number(val("stale")) };
      for (const k of ["mail", "guard_copy", "usb", "strict_review", "notify"])
        settings[k] = $("#x" + k).checked;
      result = await work("settings11", { settings });
    } else if (op === "bundle") {
      if (val("phrase") !== val("repeat")) throw Error("Passphrases must match.");
      const secret = val("phrase");
      $("#xphrase").value = $("#xrepeat").value = "";
      result = await work(op, { id, secret });
    } else if (op === "resolve")
      result = await work("review", { id, state: val("update11"), note: val("note11") });
    else if (op === "lookup") result = await work("lookup", { code: val("code11") });
    else if (op === "stamp")
      result = await work(op, { id, digest: data.files.find((x) => x.id === id).sha256 });
    else if (op === "confirm-device") result = await work("usb-state", { key: arg, state: extra });
    else result = await work(op, { id });
    if (["drill", "bulk", "bundle", "stamp", "lookup", "versions-check"].includes(op)) {
      dialog(
        {
          stamp: "Marked copy saved",
          lookup: "Document record",
          bulk: "New copies saved",
          drill: "Recovery test passed",
          bundle: "Encrypted bundle verified",
          "versions-check": "Current version check",
        }[op],
        evidence("Result", result.result) + actions(button("close", "Done")),
      );
    } else {
      $("#details").close();
      toast(result.result || "Saved");
    }
    await load();
  } catch (err) {
    if ($("#details").open) {
      let x = $("#formerr");
      if (!x) {
        x = document.createElement("p");
        x.id = "formerr";
        x.setAttribute("role", "alert");
        $("#detailin").append(x);
      }
      x.textContent = err.message;
      x.scrollIntoView({ block: "nearest" });
    } else toast(err.message, true);
  } finally {
    acting = false;
  }
}
document.addEventListener("copy", (event) => {
  if (
    !data?.suite?.guard?.settings?.guard_copy ||
    !["files", "activity", "alerts", "cases", "coverage", "inbox"].includes(page)
  )
    return;
  const selection = window.getSelection();
  if (!selection?.rangeCount || selection.isCollapsed || event.target.closest?.("input,textarea")) return;
  const range = selection.getRangeAt(0);
  if (
    [...document.querySelectorAll("#body td,#detailin .evidence,#detailin dd")].some((el) =>
      range.intersectsNode(el),
    )
  ) {
    event.preventDefault();
    toast("Copying evidence is limited by the local policy.", true);
  }
});
