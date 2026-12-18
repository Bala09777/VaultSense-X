"use strict";
function health15Page() {
  const h = data.suite.health15;
  if (!h) return pane("Security health", "Administrator access required.");
  const labels = { urgent: "Priority", review: "Review", unknown: "Pending", ok: "Passed" };
  const counts = h.counts;
  const segments = h.checks
    .map((check, i) => {
      const at = ((i * 36 - 90) * Math.PI) / 180;
      const end = at + (31 * Math.PI) / 180;
      const xy = (theta) =>
        (65 + 54 * Math.cos(theta)).toFixed(1) + " " + (65 + 54 * Math.sin(theta)).toFixed(1);
      return '<path class="hs-' + check.state + '" d="M' + xy(at) + " A54 54 0 0 1 " + xy(end) + '"/>';
    })
    .join("");
  const summary = counts.urgent
    ? "Prioritize " + n(counts.urgent) + (counts.urgent === 1 ? " check" : " checks")
    : counts.review
      ? "Review " + n(counts.review) + (counts.review === 1 ? " check" : " checks")
      : counts.unknown
        ? "Checks pending"
        : "All local checks passed";
  const head =
    '<section class="hs-banner card"><div class="hs-meter" aria-hidden="true">' +
    '<svg viewBox="0 0 130 130" fill="none" stroke="currentColor" stroke-width="6">' +
    segments +
    "</svg>" +
    "<strong>" +
    n(counts.ok) +
    "<span> / " +
    n(h.checks.length) +
    "</span></strong><small>Passed</small></div>" +
    '<div class="hs-lead"><span class="label">My sandbox &nbsp; / &nbsp; Local checks</span><h2>' +
    e(summary) +
    "</h2>" +
    '<div class="hs-legend">' +
    Object.entries(labels)
      .map(([k, v]) => '<span class="hs-' + k + '">' + n(counts[k]) + " " + v + "</span>")
      .join("") +
    "</div></div>" +
    '<div class="hs-evidence"><span class="label">Active findings</span><div>Possible secrets<b>' +
    n(h.secrets) +
    "</b></div><div>Protected excerpts<b>" +
    n(h.partial) +
    "</b></div></div></section>";
  const cards = h.checks
    .map(
      (check) =>
        '<section class="hs-entry card"><div class="hs-info"><h3>' +
        e(check.title) +
        '</h3><span class="hs-state hs-' +
        check.state +
        '">' +
        labels[check.state] +
        "</span></div><p>" +
        e(check.detail) +
        "</p>" +
        link("go:" + check.page, check.link) +
        "</section>",
    )
    .join("");
  return (
    '<div class="hs-layout">' +
    head +
    '<div class="hs-grid">' +
    cards +
    '<div class="hs-note"><span class="label">Scope of these checks</span><p>My sandbox covers two local folders. Lab examples are excluded from file findings. Offline devices, short-lived changes and unsupported file text can leave gaps.</p></div></div></div>'
  );
}
