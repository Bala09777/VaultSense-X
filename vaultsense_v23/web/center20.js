"use strict";
let r20 = { tab: "overview", category: "All", demo: null };
document.addEventListener("vault:locked", () => {
  r20 = { tab: "overview", category: "All", demo: null };
});
const rTabs = {
  overview: "Summary",
  discovery: "Discovery",
  accounts: "Accounts",
  fleet: "Endpoints",
  response: "Response",
};
const rQuantity = (value, noun) => n(value) + " " + noun + (value === 1 ? "" : "s");
const rData = () => r20.demo || data.center20;
const rb = (cmd, label, icon = "", primary = false) =>
  button("r20:" + cmd, label, icon, primary ? "primary" : "");
const rLabel = (value, mood = "") => `<span class="r-label ${mood}">${e(value)}</span>`;
const rEmpty = (title, help, action = "") =>
  `<div class="r-empty"><strong>${e(title)}</strong><p>${e(help)}</p>${action}</div>`;
function rTools() {
  if (r20.demo) return rb("live", "Back to sandbox", "arrow", true);
  return admin()
    ? button("scan", "Scan now", "scan") + rb("demo", "Run demo", "flask", true)
    : button("refresh", "Refresh", "refresh");
}
function rCard(icon, title, body, aside = "", extra = "") {
  return `<section class="card r-card ${extra}"><div class="r-head"><h2>${ico(icon)}${e(title)}</h2>${aside}</div>${body}</section>`;
}
function rMetrics(s) {
  const external = s.discovery.items.filter((x) => x.path.startsWith("external/")).length;
  const unusual = s.model.profiles.filter((x) => x.state === "UNUSUAL").length;
  const { pending, active } = s.counts;
  const current = s.fleet.filter((x) => x.health === "RECENT").length;
  const cards = [
    [
      "discovery",
      "folder",
      "Sensitive files",
      s.discovery.items.length,
      external + " in external",
      external ? "warm" : "",
    ],
    [
      "accounts",
      "user",
      "Account outliers",
      s.model.profiles.some((x) => x.state !== "LEARNING") ? unusual : "—",
      s.model.profiles.length ? rQuantity(s.model.profiles.length, "profile") : "Awaiting events",
      unusual ? "warm" : "",
    ],
    ["fleet", "nodes", "Paired endpoints", s.fleet.length, rQuantity(current, "recent report"), ""],
    [
      "response",
      "shield",
      "Awaiting review",
      pending,
      active ? rQuantity(active, "active pause") : "Transfer proposals",
      pending ? "warm" : "",
    ],
  ];
  return `<div class="r-metrics">${cards.map(([k, i, label, count, sub, color]) => `<button class="card r-stat ${color}" data-action="r20:tab:${k}"><span>${ico(i)}${e(label)}</span><strong>${e(count)}</strong><small>${e(sub)}</small></button>`).join("")}</div>`;
}
const rHours = (i) => String(i * 3).padStart(2, "0");
function rZone(offset) {
  const v = Math.abs(offset);
  return (
    "UTC" +
    (offset < 0 ? "−" : "+") +
    String(Math.floor(v / 60)).padStart(2, "0") +
    ":" +
    String(v % 60).padStart(2, "0")
  );
}
function rMap(h) {
  let g =
    '<div class="r-heat"><small></small>' +
    h.cells[0].map((_, i) => "<small>" + rHours(i) + "</small>").join("");
  h.cells.forEach((day, y) => {
    const d = h.days[y],
      name = new Date(d + "T00:00:00Z").toLocaleDateString("en-GB", {
        day: "numeric",
        month: "short",
        timeZone: "UTC",
      });
    g += "<span>" + e(name) + "</span>";
    day.forEach((cell, x) => {
      const a = cell.count;
      const level = a === 0 ? 0 : a === 1 ? 1 : a < 4 ? 2 : a < 8 ? 3 : 4;
      const title = d + " · " + rHours(x) + ":00–" + rHours(x + 1) + ":00 · " + a + " events";
      g += `<button aria-label="${e(title)}" title="${e(title)}" data-action="r20:cell:${y}:${x}" class="r-c${level}">${a ? (a > 99 ? "99+" : n(a)) : ""}</button>`;
    });
  });
  g += `</div><div class="r-foot"><span>${rZone(h.offset)} · 3-hour blocks</span><span class="r-scale">0 <i class="r-c0"></i><i class="r-c1"></i><i class="r-c2"></i><i class="r-c3"></i><i class="r-c4"></i> 8+</span></div>
 <p class="r-hint">Select a block to inspect events. Each file event counts once across exposure rules.</p>`;
  return rCard("grid", "Data exposure", g, rLabel(h.total + " events · 7 days"), "r-map");
}
function rCell(h, y, x) {
  const b = h.cells[y][x];
  const entries = b.latest
    .map(
      (l) =>
        `<div class="r-detail"><strong>${e(l.time)} · Case #${n(l.cid)}</strong><p>${e(l.rules.split(",").join(" · "))}</p></div>`,
    )
    .join("");
  dialog(
    "Exposure events",
    `<p>${e(h.days[y])} · ${rHours(x)}:00–${rHours(x + 1)}:00 ${rZone(h.offset)}</p>${r20.demo ? rLabel("Synthetic demo", "gold") : ""}<p>${rQuantity(b.count, "event")} in this block. Includes VS-01, VS-08, VS-13 and VS-14.</p>${b.count ? '<span class="label">Latest five or fewer</span>' + entries : ""}${actions(button("close", "Close"))}`,
  );
}
function rSummary(s) {
  const active = s.warnings.filter((x) => ["OPEN", "INVESTIGATING"].includes(x.status));
  const w = active[0] || s.warnings[0];
  const stripe = `<div class="r-wave ${active.length ? "rg-warn" : ""}"><svg viewBox="0 0 300 54" aria-hidden="true"><path d="M0 29 H40 L46 26 L51 33 L56 26 L61 29 H94 L103 23 L109 38 L116 5 L125 48 L132 17 L140 29 H181 L194 26 L200 31 L209 29 H244 L251 22 L259 35 L266 28 H300" fill="none" stroke="currentColor" stroke-width="2"/></svg></div>`;
  const desc = w
    ? `<h3>${e(active.length ? "Rapid changes detected" : "Last warning reviewed")}</h3><p>${e(w.description)}</p><small>Case #${n(w.cid)} · ${e(w.observed_at)} UTC</small>`
    : `<h3>${e(s.uncertain ? "Coverage incomplete" : "No recorded warning")}</h3><p>Watches for rapid changes, missing files, unusual suffixes and sharp increases in byte randomness within 60 seconds.</p><small>Only monitored protected files are covered.</small>`;
  const status = active.length
    ? rLabel("VS-15 · Review", "red")
    : rLabel(w ? "Reviewed" : "VS-15", "muted");
  const attention = rCard(
    "alert",
    "Ransomware watch",
    stripe +
      desc +
      actions(
        rb("tab:response", "Review responses", "arrow"),
        s.scope === "TRAINING" ? "" : link("go:alerts", "Alerts"),
      ),
    status,
    "r-warning",
  );
  const highlights = [
    [
      "discovery",
      "Document matches",
      rQuantity(s.discovery.items.filter((f) => f.categories.includes("Shared text")).length, "file") +
        " with shared text",
      "Checks normalized word groups at the beginning, middle and end of supported documents.",
    ],
    [
      "accounts",
      "Behaviour model",
      s.model.profiles.length
        ? rQuantity(s.model.profiles.filter((x) => x.state !== "LEARNING").length, "trained profile")
        : "Needs attributed events",
      "Compares five activity measures with earlier active hours on the same account and host.",
    ],
    [
      "fleet",
      "Endpoint reports",
      s.fleet.length
        ? "Needs review · " + n(s.fleet.filter((x) => x.health !== "RECENT").length)
        : "No paired devices",
      "Compare signed inventories, matches and recent changes across paired devices.",
    ],
  ];
  return `<div class="r-main">${rMap(s.map)}${attention}</div><div class="r-highlights">${highlights.map(([key, title, main, detail]) => `<section class="card r-card"><span class="label">${e(title)}</span><h3>${e(main)}</h3><p>${e(detail)}</p>${link("r20:tab:" + key, "View " + rTabs[key].toLowerCase())}</section>`).join("")}</div>`;
}
function rDiscovery(s) {
  const tags = ["All", ...Array.from(new Set(s.discovery.items.flatMap((x) => x.categories))).sort()];
  const selected = tags.includes(r20.category) ? r20.category : "All";
  const found = s.discovery.items.filter((f) => selected === "All" || f.categories.includes(selected));
  const choices = tags
    .map(
      (t, i) =>
        `<button aria-pressed="${t === selected}" data-action="r20:category:${i}">${e(t)}</button>`,
    )
    .join("");
  const rows = found.map((f) =>
    row([
      pathCell(f.path, "r20:file:" + f.id),
      tag(f.label),
      '<span class="r-tags">' + f.categories.map((x) => rLabel(x)).join("") + "</span>",
      rb("file:" + f.id, "Inspect"),
    ]),
  );
  const head = `<p class="r-hint">${rQuantity(s.discovery.total, "file")} inventoried · ${n(s.discovery.hashed)} hash only. Includes sensitive classifications and matching excerpts. Raw values are omitted.</p>`;
  return rCard(
    "folder",
    "Sensitive data discovery",
    head +
      '<div class="r-select">' +
      choices +
      "</div>" +
      (rows.length
        ? table(["File", "Classification", "Detected categories", "Evidence"], rows)
        : rEmpty(
            "No matching files",
            "Use Scan now after adding authorized test files to either sandbox folder.",
          )),
    rLabel(rQuantity(found.length, "file")),
  );
}
function rAccounts(s) {
  const info = `<p class="r-hint">Local nearest-neighbour model · ${rQuantity(s.model.sample, "attributed event")}${s.model.capped ? " (sample capped)" : ""}. Learns from 24–96 earlier active hours per source, host and account. An outlier needs investigation.</p>`;
  const cards = s.model.profiles
    .map(
      (a, i) =>
        `<article class="r-item"><div class="r-split"><strong>${e(a.actor)}</strong>${rLabel(fmt(a.state), a.state === "UNUSUAL" ? "gold" : a.state === "LEARNING" ? "muted" : "")}</div><p>${e(a.host)} · ${e(a.source)}</p><small>${e(a.bucket)} UTC · ${rQuantity(a.training, "prior hour")}</small><p>${e(a.reasons.join(" · ") || (a.state === "LEARNING" ? rQuantity(24 - a.training, "more active hour") + " needed." : "Within this account’s learned range."))}</p>${link("r20:profile:" + i, "View model details")}</article>`,
    )
    .join("");
  return rCard(
    "user",
    "Account behaviour",
    info +
      (cards
        ? '<div class="r-items">' + cards + "</div>"
        : rEmpty(
            "Waiting for account history",
            "Import approved audit records containing account, host and time. File ownership alone cannot identify an actor.",
            admin() && !r20.demo ? rb("import", "Import events", "plus") : "",
          )),
    rLabel("5 features · local ML"),
  );
}
function rFleet(s) {
  const rows = s.fleet.map((h, i) => {
    const v = h.current;
    return row([
      `<b>${e(h.name)}</b><small class="r-under">${e(h.os || "System unknown")}</small>`,
      rLabel(fmt(h.health), h.health === "RECENT" ? "" : "gold"),
      e(h.received || "Waiting"),
      h.items == null ? "—" : n(h.items),
      v ? n(v.matches) : "—",
      v && v.added !== null ? n(v.added) + " / " + n(v.changed) + " / " + n(v.absent) : "—",
      rb("device:" + i, "History"),
    ]);
  });
  return rCard(
    "nodes",
    "Central endpoint monitor",
    '<p class="r-hint">Reports arrive as signed inventory files. Recent means a fresh report was received. Changes compare complete snapshots for the same endpoint and media type.</p>' +
      (rows.length
        ? table(
            [
              "Endpoint",
              "Report",
              "Received UTC",
              "Files",
              "Matches",
              "New / changed / absent",
              "Timeline",
            ],
            rows,
          )
        : rEmpty(
            "No paired endpoints",
            "Use Devices to pair an authorized exporter. Import its signed JSON or supply it in sandbox/feeds.",
          )) +
      (s.scope === "TRAINING"
        ? ""
        : actions(
            button("go:devices", "Manage devices", "desktop"),
            admin() ? rb("import", "Import report", "plus") : "",
          )),
    rLabel(s.fleet.length + " paired"),
  );
}
function rResponse(s) {
  const items = s.proposals
    .map((q, i) => {
      const body = `<div class="r-split"><strong>${e(q.rule)} · Case #${n(q.cid)}</strong>${rLabel(fmt(q.status), q.status === "ACTIVE" ? "red" : q.status === "PENDING" ? "gold" : "muted")}</div><p class="r-filename">${e(q.path)}</p><p>${e(q.target === "ALL" ? "Pause all in-app transfers" : "Pause transfers of the matching file version")}</p><small>${e(q.status === "ACTIVE" ? "Paused until " + q.until : q.status === "PENDING" ? "Review by " + q.until : "Proposed " + q.created)} UTC</small>`;
      let a = "";
      if (s.authorised) {
        if (q.status === "PENDING")
          a = actions(
            rb("decide:" + i + ":approve", "Review pause", "shield", true),
            rb("decide:" + i + ":decline", "Decline"),
          );
        if (q.status === "ACTIVE")
          a = actions(rb("decide:" + i + ":release", "Release pause", "shield"));
        if (q.note) a += "<p>Decision · " + e(q.note) + "</p>";
        if (q.release_note) a += "<p>Release · " + e(q.release_note) + "</p>";
      }
      return '<article class="r-item">' + body + a + "</article>";
    })
    .join("");
  const help =
    '<p class="r-hint">Review proposals below. Automatic pauses apply only to VS-15 when enabled. All pauses cover VaultSense transfers only. Other apps can still copy files.</p>';
  const trial =
    s.scope === "TRAINING"
      ? '<div class="r-practice">' +
        (s.proof
          ? "<strong>Demo passed · transfer blocked during the pause and allowed after release.</strong>"
          : rb("practice", "Test approval in demo", "shield", true)) +
        "</div>"
      : "";
  return response23(s) + rCard(
    "shield",
    "Response approvals",
    help +
      (s.proposals.length >= 100
        ? '<p class="r-hint">Showing up to 100 proposals, with active pauses and pending reviews first.</p>'
        : "") +
      trial +
      (items
        ? '<div class="r-items">' + items + "</div>"
        : rEmpty(
            "No proposals yet",
            "New VS-08, VS-10, VS-13, VS-14 and VS-15 events can trigger a proposal in My sandbox.",
          )),
    rLabel("15 min · reversible"),
  );
}
function rView() {
  const s = rData();
  if (!s) return pane("Risk center", "Loading local observations…");
  const demo = s.scope === "TRAINING";
  const notice = demo
    ? `<div class="r-notice">${ico("flask")}<span><b>Isolated demo</b> · Synthetic files, accounts and signed endpoint reports. Your sandbox stays unchanged.</span>${rb("live", "Exit demo")}</div>`
    : s.uncertain
      ? '<div class="r-notice">Incomplete scan. Review the coverage warning before acting.</div>'
      : "";
  const tabs = Object.keys(rTabs)
    .map(
      (k) => `<button data-action="r20:tab:${k}" aria-pressed="${r20.tab === k}">${rTabs[k]}</button>`,
    )
    .join("");
  const section = {
    overview: rSummary,
    discovery: rDiscovery,
    accounts: rAccounts,
    fleet: rFleet,
    response: rResponse,
  }[r20.tab];
  return `<div class="r20">${notice}${rMetrics(s)}<div role="group" aria-label="Risk views" class="r-select r-tabs">${tabs}</div>${section(s)}</div>`;
}
async function rAction([cmd, arg, extra]) {
  if (page !== "risk" || acting) return;
  const s = rData(),
    i = Number(arg);
  if (cmd === "tab") {
    r20.tab = arg;
    drawBody();
    return;
  }
  if (cmd === "category") {
    r20.category = [
      "All",
      ...Array.from(new Set(s.discovery.items.flatMap((x) => x.categories))).sort(),
    ][i];
    drawBody();
    return;
  }
  if (cmd === "cell") return rCell(s.map, i, Number(extra));
  if (cmd === "file") {
    const f = s.discovery.items.find((v) => v.id === i);
    if (!f) return;
    dialog(
      "Discovery evidence",
      evidence("Relative path", f.path) +
        facts([
          ["Classification", f.label],
          ["Size", bytes(f.size)],
          ["Categories", f.categories.join(", ") || "Review"],
        ]) +
        f.reasons.map((x) => '<p class="r-detail">' + e(x) + "</p>").join("") +
        actions(button("close", "Close")),
    );
    return;
  }
  if (cmd === "profile") {
    const p = s.model.profiles[i];
    const pairs = Object.entries(p.current).map(([k, v]) => [fmt(k), n(v)]);
    const text =
      p.distance === null
        ? "Still learning. The model needs 24 earlier active hours."
        : "Distance " +
          p.distance +
          " · learned cutoff " +
          p.expected +
          ". Higher activity on at least one feature is required for an outlier.";
    dialog(
      "Account model",
      evidence("Account and endpoint", p.actor + " · " + p.host) +
        facts(pairs) +
        "<p>" +
        e(text) +
        "</p><p>The model compares the latest active hour with its five nearest earlier hours. It scales each feature by its typical variation. A partial hour or incomplete export may change the result.</p>" +
        actions(button("close", "Close")),
    );
    return;
  }
  if (cmd === "device") {
    const h = s.fleet[i];
    const items = h.history
      .map(
        (v) =>
          '<div class="r-detail"><strong>' +
          e(v.received) +
          " UTC · " +
          e(v.media) +
          "</strong><p>" +
          n(v.total) +
          " items · " +
          n(v.matches) +
          " protected matches · " +
          n(v.skipped) +
          " skipped</p><small>" +
          e(
            v.added === null
              ? v.skipped
                ? "Partial report. Previous complete baseline retained."
                : "Complete reference snapshot."
              : "Added " + v.added + " · changed " + v.changed + " · absent " + v.absent,
          ) +
          "</small></div>",
      )
      .join("");
    dialog(
      "Report history",
      evidence("Signed endpoint", h.name) +
        "<p>Up to 12 latest signed receipts. An absent identifier can also mean a rename. A digest match cannot identify who moved a file.</p>" +
        (items || "<p>Waiting for a signed v2 receipt.</p>") +
        actions(button("close", "Close")),
    );
    return;
  }
  if (cmd === "decide" && s.authorised && !r20.demo) {
    const q = s.proposals[i];
    if (!q) return;
    const label = { approve: "Approve pause", release: "Release pause", decline: "Decline proposal" }[
      extra
    ];
    const warning =
      extra === "approve"
        ? "This pauses " +
          (q.target === "ALL"
            ? "all transfers through this application"
            : "in-app transfers for this file version") +
          " for 15 minutes. The original files stay in place."
        : extra === "release"
          ? "This ends this specific pause. Other active pauses remain in effect."
          : "The application will leave transfers unchanged.";
    dialog(
      label,
      evidence("Case #" + q.cid + " · " + q.rule, q.path) +
        "<p>" +
        e(warning) +
        '</p><label class="vxfield">Reason for decision<textarea id="r-note" maxlength="240" rows="3" placeholder="Avoid sensitive details"></textarea></label><p role="alert" id="r-error"></p>' +
        actions(button("close", "Cancel"), rb("confirm:" + q.id + ":" + extra, label, "shield", true)),
    );
    return;
  }
  if (cmd === "import") {
    return control(["import"]);
  }
  if (cmd === "live") {
    r20 = { tab: "overview", category: "All", demo: null };
    render();
    await load();
    return;
  }
  if (!["confirm", "demo", "practice"].includes(cmd) || !admin()) return;
  const currentToken = token;
  acting = true;
  generation++;
  loading = false;
  try {
    if (cmd === "confirm") {
      if (r20.demo || !s.authorised) throw Error("Training mode cannot change the live workspace.");
      const result = await work("response20", { id: i, choice: extra, note: $("#r-note").value.trim() });
      $("#details").close();
      toast(result.result);
      await load();
    } else {
      toast("Running checks in a temporary training lab…");
      const x = await request("risk-demo" + (cmd === "practice" ? "?approve=true" : ""), "POST");
      if (page !== "risk" || !currentToken || token !== currentToken) return;
      r20 = { tab: cmd === "practice" ? "response" : "overview", category: "All", demo: x };
      render();
      toast(
        cmd === "practice" ? "Practice pause verified and released" : "Demo ready · synthetic data only",
      );
    }
  } catch (err) {
    if ($("#r-error")) $("#r-error").textContent = err.message;
    else toast(err.message, true);
  } finally {
    acting = false;
  }
}
