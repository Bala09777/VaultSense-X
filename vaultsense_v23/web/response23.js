"use strict";
let drill23 = null;
document.addEventListener("vault:locked", () => {
  drill23 = null;
});
const btn23 = (action, label, icon = "", hot = false) =>
  button("v23:" + action, label, icon, hot ? "primary" : "");
function response23(s) {
  if (s.scope === "TRAINING") return "";
  const p = s.automation23;
  const setting = !p.valid ? "Check policy" : p.enabled ? "Auto-pause on" : "Manual approval";
  const summary = !p.valid
    ? "Policy check failed. New warnings will require manual review."
    : p.enabled
      ? "New VS-15 warnings pause requests and approvals through VaultSense for 15 minutes. Review the evidence and release the pause below."
      : "New warnings wait for an administrator. You can enable a 15-minute pause for new VS-15 warnings.";
  return (
    '<section class="card x23"><div class="x23-top"><h2>' +
    ico("shield") +
    "Transfer protection</h2>" +
    rLabel(setting, !p.valid ? "red" : p.enabled ? "" : "muted") +
    "</div><p>" +
    e(summary) +
    "</p>" +
    '<div class="x23-track">' +
    [
      ["scan", "Detect", "Unusual file changes"],
      ["lock", "Pause", "In-app transfers"],
      ["history", "Recover", "Verify earlier copies"],
      ["shield", "Release", "Resume transfers"],
    ]
      .map(
        ([icon, k, v]) => "<div>" + ico(icon) + "<span><b>" + k + "</b><small>" + v + "</small></span></div>",
      )
      .join("") +
    "</div>" +
    (s.authorised
      ? '<div class="x23-bottom"><p>Try the full sequence on three temporary files. Your sandbox stays unchanged.</p>' +
        actions(
          p.valid
            ? btn23(
                "policy:" + p.revision + ":" + (p.enabled ? 0 : 1),
                p.enabled ? "Disable auto-pause" : "Enable auto-pause",
                "settings",
              )
            : "",
          btn23("drill", "Run response drill", "flask", true),
        ) +
        "</div>"
      : "") +
    "</section>"
  );
}
function recover23() {
  if (!admin()) return "";
  return (
    '<section class="card x23"><div class="x23-top"><h2>' +
    ico("shield") +
    "Restored copies</h2>" +
    rLabel("SHA-256") +
    '</div><div class="x23-bottom"><p>Check up to eight recent single-file restores against encrypted versions. A newer live file can have a different hash.</p>' +
    btn23("copies", "Check restored copies", "scan", true) +
    "</div></section>"
  );
}
const states23 = {
  MATCH: "Match",
  MISSING: "Missing",
  CHANGED: "Different",
  UNAVAILABLE: "Unavailable",
  VERSION_ERROR: "Backup error",
  UNCHECKED: "Unchecked",
};
function compare23(x) {
  const color = x.copy === "MATCH" ? "" : "red";
  return (
    '<article class="x23-result"><div class="x23-top"><strong>Version #' +
    e(x.version) +
    "</strong>" +
    rLabel("Restored copy · " + (states23[x.copy] || "Unknown"), color) +
    "</div><p>" +
    e(x.path || "Version unavailable") +
    "</p><small>Restored " +
    e(x.restored) +
    " UTC</small>" +
    (x.target ? '<p class="x23-file">sandbox/' + e(x.target) + "</p>" : "") +
    (x.expected
      ? "<details><summary>Compare SHA-256</summary><b>Encrypted version after decryption</b><code>" +
        e(x.expected) +
        "</code><b>Restored file</b><code>" +
        e(x.actual || "Unavailable") +
        "</code></details>"
      : "") +
    "<p>Live file · " +
    e(states23[x.source] || "Unknown") +
    "<br>Checked " +
    e(x.checked) +
    " UTC</p></article>"
  );
}
function checks23(r) {
  const count = r.checks.length;
  dialog(
    !count
      ? "No restore records"
      : r.state === "PASSED"
        ? "Restored copies verified"
        : "Review restored copies",
    (count
      ? "<p>" +
        e(r.matched) +
        " of " +
        e(count) +
        " restored copies match their saved versions. " +
        (r.more ? "Showing the latest eight single-file restores. " : "") +
        "The live file is checked separately.</p>"
      : "<p>Choose Restore copy under Recovery → Latest versions. An in-memory test or a restored set does not create a single-file receipt.</p>") +
      r.checks.map(compare23).join("") +
      actions(button("close", "Done", "shield", "primary")),
  );
  $("#details").scrollTop = 0;
}
function result23(r) {
  drill23 = r;
  const steps = [
    ["Detected", r.changed + " synthetic file changes triggered VS-15."],
    ["Paused", "Blocked a new request and an existing approval."],
    ["Recovered", r.restored + " earlier copies restored with matching SHA-256 hashes."],
    ["Released", "A test transfer succeeded after release. The audit chain passed verification."],
  ];
  dialog(
    "Response drill passed",
    '<div class="x23-top">' +
      rLabel("Isolated training") +
      mono(r.at + " UTC") +
      "</div>" +
      '<ol class="x23-results">' +
      steps
        .map(
          ([label, desc]) =>
            "<li>" + ico("shield") + "<div><b>" + e(label) + "</b><p>" + e(desc) + "</p></div></li>",
        )
        .join("") +
      "</ol>" +
      "<p>The test released the pause early. It changed no live files or settings.</p>" +
      actions(btn23("download", "Save drill JSON", "down"), button("close", "Done", "shield", "primary")),
  );
  $("#details").scrollTop = 0;
}
async function act23([cmd, a, b]) {
  if (!token || !data || !admin() || acting) return;
  const session = token;
  if (cmd === "download" && drill23) {
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(drill23, null, 2) + "\n"], { type: "application/json" }),
    );
    const link = document.createElement("a");
    link.download = "VaultSense-Training-Drill.json";
    link.href = url;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    return;
  }
  if (cmd === "policy" && page === "risk" && !r20.demo) {
    const enable = b === "1";
    return dialog(
      enable ? "Enable automatic transfer pause?" : "Return to manual approval?",
      (enable
        ? "<p>When VS-15 detects unusual changes to protected files, pause new requests and pending approvals through VaultSense for 15 minutes. File edits and operating system copies remain possible.</p><p>Legitimate bulk edits can trigger a warning. An administrator can release the pause early.</p>"
        : "<p>Future warnings will require approval. Active pauses stay in effect until released or expired.</p>") +
        actions(
          button("close", "Cancel"),
          btn23(
            "save:" + Number(a) + ":" + Number(b),
            enable ? "Enable for VS-15" : "Use manual approval",
            "shield",
            true,
          ),
        ),
    );
  }
  if (!["save", "copies", "drill"].includes(cmd)) return;
  if (cmd !== "copies" && (page !== "risk" || r20.demo)) return;
  acting = true;
  generation++;
  loading = false;
  try {
    if (cmd === "save") {
      const x = await work("pause23", { enabled: b === "1", revision: Number(a), confirm: "VS-15" });
      if (session !== token) return;
      $("#details").close();
      await load();
      if (session === token) toast(x.result);
      return;
    }
    toast(cmd === "copies" ? "Verifying restored copies…" : "Running the isolated response drill…");
    const r = await work(cmd === "copies" ? "copies23" : "exercise23");
    if (session !== token) return;
    $("#toast").hidden = true;
    if (cmd === "copies") checks23(r);
    else result23(r);
  } catch (err) {
    if (session === token)
      dialog("Check this action", "<p>" + e(err.message) + "</p>" + actions(button("close", "Close")));
  } finally {
    acting = false;
  }
}
