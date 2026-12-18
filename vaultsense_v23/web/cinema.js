"use strict";
/* Visual effects are independent of sign-in, monitoring and data collection. */
(() => {
  const one = (s, scope = document) => scope.querySelector(s);
  const many = (s, scope = document) => Array.from(scope.querySelectorAll(s));
  const doc = document.documentElement,
    sign = one("#sign"),
    panel = one("#console");
  const intro = one("#intro"),
    stage = one(".stage", intro),
    skip = one("#skipFilm");
  const system = window.matchMedia("(prefers-reduced-motion: reduce)");
  const modeKey = "vsx-motion",
    seenKey = "vsx-intro-v20";
  function stored(key, tab = false) {
    try {
      return (tab ? sessionStorage : localStorage).getItem(key);
    } catch {
      return null;
    }
  }
  function save(key, v, tab = false) {
    try {
      (tab ? sessionStorage : localStorage).setItem(key, v);
    } catch {}
  }
  let enabled = (stored(modeKey) ?? stored("vsx-motion-v12")) !== "off" && !system.matches;
  let film,
    endTimer,
    loadTimer,
    lastFocus = null,
    displayed = "",
    lastCounts = [],
    introAuto = false;
  const compact = (navigator.hardwareConcurrency || 2) <= 2 || (navigator.deviceMemory || 4) <= 2;
  doc.classList.toggle("compact-fx", compact);
  const animations = new Set();
  const ease = "cubic-bezier(.18,.73,.17,1)";
  function play(el, frames, ms = 470, delay = 0, easing = ease) {
    if (!enabled || !el || typeof el.animate !== "function" || document.hidden) return;
    const a = el.animate(frames, { duration: ms, easing, delay, fill: "backwards" });
    animations.add(a);
    a.oncancel = a.onfinish = () => animations.delete(a);
  }
  function rise(el, delay = 0, y = 13) {
    play(
      el,
      [
        { opacity: 0, transform: "translateY(" + y + "px)" },
        { opacity: 1, transform: "none" },
      ],
      490,
      delay,
    );
  }
  function paint() {
    doc.classList.toggle("still", !enabled);
    document.dispatchEvent(new Event("vault:field"));
    many("[data-motion]").forEach((b) => {
      b.setAttribute("aria-pressed", String(enabled));
      b.title = enabled ? "Turn motion off" : "Turn motion on";
      const t = one(".motion-name", b);
      if (t) t.textContent = enabled ? "Motion on" : "Motion off";
    });
    many("[data-replay]").forEach((b) => {
      b.disabled = !enabled;
      b.title = enabled ? "Replay intro" : "Enable motion to replay";
    });
    if (!enabled) {
      finish(false);
      for (const a of animations) a.cancel();
    }
  }
  const gate = one(".gate", intro);
  function finish(animated) {
    clearTimeout(endTimer);
    clearTimeout(loadTimer);
    if (intro.hidden) return;
    intro.hidden = true;
    if (film) {
      film.pause();
      film.removeAttribute("src");
      film.load();
      film = null;
    }
    intro.classList.remove("leaving", "show-film", "no-film", "playing");
    stage.replaceChildren();
    gate.replaceChildren();
    document.dispatchEvent(new Event("vault:field"));
    doc.classList.remove("in-film");
    sign.inert = false;
    panel.inert = false;
    if (lastFocus?.isConnected && lastFocus !== document.body && !lastFocus.closest("[hidden]"))
      lastFocus.focus({ preventScroll: true });
    else if (!sign.hidden && !introAuto) one("#code").focus({ preventScroll: true });
    lastFocus = null;
    if (animated && !sign.hidden) {
      rise(one(".access-surface"), 20, 9);
      play(
        one("#insignia"),
        [
          { opacity: 0, transform: "scale(.973)" },
          { opacity: 1, transform: "none" },
        ],
        510,
      );
    }
  }
  function launch(auto = false) {
    if (!enabled || !intro.hidden || one("#details").open) return;
    introAuto = auto;
    lastFocus = document.activeElement;
    if (auto) save(seenKey, "seen", true);
    const emblem = one("#insignia").cloneNode(true);
    emblem.removeAttribute("id");
    stage.replaceChildren(emblem);
    intro.hidden = false;
    doc.classList.add("in-film");
    sign.inert = true;
    panel.inert = true;
    skip.focus({ preventScroll: true });
    document.dispatchEvent(new Event("vault:field"));
    endTimer = setTimeout(() => finish(true), 9000);
    intro.classList.add("playing");
    const video = document.createElement("video");
    film = video;
    video.muted = true;
    video.defaultMuted = true;
    video.playsInline = true;
    video.preload = "auto";
    video.disablePictureInPicture = true;
    video.setAttribute("aria-hidden", "true");
    video.className = "spin-film";
    gate.append(video);
    function fallback() {
      if (video !== film || intro.hidden || intro.classList.contains("no-film")) return;
      clearTimeout(loadTimer);
      clearTimeout(endTimer);
      video.pause();
      intro.classList.add("no-film");
      document.dispatchEvent(new Event("vault:field"));
      endTimer = setTimeout(() => finish(true), 2100);
    }
    video.addEventListener("error", fallback, { once: true });
    video.addEventListener(
      "playing",
      () => {
        if (video !== film || intro.classList.contains("no-film")) return;
        clearTimeout(loadTimer);
        intro.classList.add("show-film");
      },
      { once: true },
    );
    video.addEventListener(
      "ended",
      () => {
        if (video === film) finish(true);
      },
      { once: true },
    );
    loadTimer = setTimeout(fallback, 2250);
    video.src = "/assets/entry.webm";
    video.play().catch(fallback);
  }
  skip.addEventListener("click", () => finish(false));
  document.addEventListener(
    "keydown",
    (e) => {
      if (!intro.hidden && (e.key === "Escape" || e.key === " " || e.key === "Enter")) {
        e.preventDefault();
        e.stopImmediatePropagation();
        finish(false);
      }
    },
    true,
  );
  many("[data-replay]").forEach((b) => b.addEventListener("click", () => launch(false)));
  many("[data-motion]").forEach((b) =>
    b.addEventListener("click", () => {
      enabled = !enabled;
      save(modeKey, enabled ? "on" : "off");
      paint();
    }),
  );
  system.addEventListener("change", (e) => {
    enabled = !e.matches && (stored(modeKey) ?? stored("vsx-motion-v12")) !== "off";
    paint();
  });
  document.addEventListener("visibilitychange", () => {
    doc.classList.toggle("sleep", document.hidden);
    if (document.hidden && !intro.hidden) finish(false);
  });
  window.addEventListener("pagehide", () => finish(false));
  document.addEventListener("vault:locked", () => {
    displayed = "";
    lastCounts = [];
    one("#readout").replaceChildren();
    finish(false);
    document.body.removeAttribute("data-view");
    rise(one(".access-surface"));
  });
  function typeText(row, delay, ms) {
    play(
      row,
      [{ clipPath: "inset(0 100% 0 0)" }, { clipPath: "inset(0 0 0 0)" }],
      ms,
      delay,
      "steps(23)",
    );
  }
  function textLine(el, value, delay, ms) {
    if (el.textContent === value) return;
    el.textContent = value;
    typeText(el, delay, ms);
  }
  function readout(current, fresh) {
    let label = one("#route");
    textLine(label, ">_  vsx / " + current, 50, 450);
    let stream = one("#readout");
    if (current !== "home") {
      if (stream.firstChild) stream.replaceChildren();
      return;
    }
    const d = data;
    const lines = [
      ["files.tracked", n(d.files.length)],
      ["events.24h", n(d.counts.day)],
      ["alerts.active", n(d.counts.active)],
      ["source", d.scope === "SIMULATED" ? "lab" : "sandbox"],
    ];
    if (fresh) stream.replaceChildren();
    lines.forEach(([key, value], i) => {
      let row = stream.children[i];
      if (!row) {
        row = document.createElement("div");
        const a = document.createElement("span");
        a.textContent = key;
        row.append(a, document.createElement("b"));
        stream.append(row);
      }
      if (row.lastElementChild.textContent !== value) {
        row.lastElementChild.textContent = value;
        typeText(row, fresh ? 340 + i * 248 : 0, 340);
      }
    });
  }
  const pass = () => {
    play(
      one(".headingLaser"),
      [
        { opacity: 0, transform: "translateX(-10%)" },
        { opacity: 1, offset: 0.25 },
        { opacity: 1, offset: 0.73 },
        { opacity: 0, transform: "translateX(102%)" },
      ],
      1030,
      25,
      "ease-in-out",
    );
  };
  document.addEventListener("click", (e) => {
    if (
      e.target.closest('[data-action="scan"],[data-action="refresh"],[data-action="pro:versions-check"]')
    )
      pass();
  });
  document.addEventListener("vault:dialog", () => {
    if (compact) {
      rise(one("#detailin"), 0, 7);
      return;
    }
    play(
      one("#detailin"),
      [
        { opacity: 0, transform: "translateY(14px)", clipPath: "inset(0 0 76% 0)" },
        { opacity: 1, transform: "none", clipPath: "inset(0 0 0% 0)" },
      ],
      340,
    );
  });
  document.addEventListener("vault:view", (e) => {
    const { page, scope } = e.detail;
    const key = page + "-" + scope;
    readout(page, key !== displayed);
    const cards = many("#body .kpi");
    const counts = cards.map((c) => one(".num", c)?.textContent);
    if (displayed === key) {
      counts.forEach((n, i) => {
        if (n !== lastCounts[i])
          play(
            one(".num", cards[i]),
            [
              { transform: "scale(1)", color: "#e6f6ff" },
              { transform: "scale(1.09)", color: "#55fff3" },
              { transform: "scale(1)", color: "#e6f6ff" },
            ],
            460,
          );
      });
    } else if (compact) {
      // Keep the layout stable while the small readouts light up.
      pass();
      rise(one("#title"), 0, 6);
      cards.forEach((card, i) => rise(one(".num", card), 55 + i * 47, 7));
      displayed = key;
    } else {
      if (!displayed) {
        rise(one("#console aside .brand"));
        many("#nav button").forEach((btn, i) =>
          play(
            btn,
            [
              { opacity: 0, transform: "translateX(-24px)" },
              { opacity: 1, transform: "none" },
            ],
            340,
            40 + i * 38,
          ),
        );
      }
      pass();
      rise(one(".heading"), 0, 14);
      play(
        one("#title"),
        [
          { opacity: 0.12, clipPath: "inset(0 100% 0 0)" },
          { opacity: 1, clipPath: "inset(0 0 0 0)" },
        ],
        480,
        70,
      );
      play(
        one(".globe"),
        [
          { opacity: 0.1, transform: "scale(1.22)" },
          { opacity: 1, transform: "scale(1)" },
        ],
        1020,
        40,
      );
      cards.forEach((card, i) => {
        const delay = 110 + i * 95;
        play(
          card,
          [
            { opacity: 0, transform: "perspective(540px) rotateX(23deg) translateY(32px)" },
            { opacity: 1, transform: "none" },
          ],
          620,
          delay,
        );
        play(
          one(".num", card),
          [
            { opacity: 0, transform: "translate(0,12px) scale(.88)" },
            { opacity: 1, transform: "none" },
          ],
          420,
          delay + 156,
        );
      });
      many("#body tbody tr")
        .slice(0, 8)
        .forEach((tr, i) =>
          play(
            tr,
            [
              { opacity: 0.05, transform: "translateX(-12px)" },
              { opacity: 1, transform: "none" },
            ],
            390,
            230 + i * 46,
          ),
        );
      many("#body > :not(.kpis),#body > .stack > .card")
        .slice(0, 8)
        .forEach((node, i) => {
          if (!node.matches(".stack") || !node.querySelector(":scope > .card"))
            rise(node, (cards.length ? 305 : 115) + i * 66, 26);
        });
      many(".chart .bar").forEach((bar, i) =>
        play(bar, [{ transform: "scaleY(0)" }, { transform: "scaleY(1)" }], 830, 480 + i * 33),
      );
      many(".wheel svg").forEach((el) =>
        play(
          el,
          [
            { transform: "rotate(-157deg) scale(.77)", opacity: 0.2 },
            { transform: "rotate(-90deg) scale(1)", opacity: 1 },
          ],
          1220,
          465,
        ),
      );
      play(one(".hero11 progress"), [{ transform: "scaleX(0)" }, { transform: "scaleX(1)" }], 680, 210);
      displayed = key;
    }
    lastCounts = counts;
  });
  paint();
  if (!stored("vsx-session", true) && !stored(seenKey, true) && !document.hidden) launch(true);
})();

/* Read-only views of the last dashboard response. The buttons only select an aggregate. */
(() => {
  const box = document.getElementById("details"),
    trigger = document.getElementById("summaryTerminal");
  function show(section) {
    if (!data || document.getElementById("console").hidden) return;
    const snap = data;
    const byClass = (list, k, v) => list.reduce((s, x) => s + Number(x[k] === v), 0);
    const totals = [
      ["Tracked files", snap.files.length],
      ["Active alerts", snap.counts.active],
      ["File events / 24h", snap.counts.day],
      ["Alerts in view", snap.alerts.length],
    ];
    const classes = ["RESTRICTED", "CONFIDENTIAL", "INTERNAL", "PUBLIC", "UNCLASSIFIED"];
    const files = classes.map((v) => [fmt(v), byClass(snap.files, "classification", v)]);
    const alerts = ["OPEN", "INVESTIGATING", "RESOLVED"].map((v) => [
      fmt(v),
      byClass(snap.alerts, "status", v),
    ]);
    alerts.push(["Other", snap.alerts.length - alerts.reduce((a, r) => a + r[1], 0)]);
    const all = { status: totals, files, alerts };
    if (!Object.hasOwn(all, section)) return;
    const output = document.getElementById("toutput");
    if (!output) return;
    const source = snap.scope === "SIMULATED" ? "Lab examples" : "My sandbox";
    document.getElementById("tscope").textContent = source + "  /  Snapshot";
    let prompt = document.createElement("div");
    prompt.className = "query";
    prompt.textContent = ">_ vsx / " + section;
    output.replaceChildren(prompt);
    for (const [name, count] of all[section]) {
      const line = document.createElement("div"),
        val = document.createElement("b");
      line.className = "tline";
      val.textContent = n(count);
      line.append(name, val);
      output.append(line);
    }
    for (const node of box.querySelectorAll("[data-summary]"))
      node.setAttribute("aria-pressed", String(node.dataset.summary === section));
  }
  trigger.addEventListener("click", () => {
    if (!data || box.open || document.getElementById("console").hidden) return;
    dialog(
      "Monitor terminal",
      '<div class="terminal"><div class="scopebar"><span id="tscope"></span><span>Read only</span></div>' +
        '<div class="terminal-split"><div class="retina" aria-hidden="true"><div class="fan"></div><img src="/assets/emblem.webp" alt=""><div class="sweep"><i></i></div></div>' +
        '<div id="toutput" aria-live="polite"></div></div>' +
        '<div class="term-actions"><button type="button" data-summary="status">Status</button><button type="button" data-summary="files">File classes</button><button type="button" data-summary="alerts">Alerts</button></div></div>',
    );
    show("status");
  });
  box.addEventListener("click", (event) => {
    const node = event.target.closest("[data-summary]");
    if (node && box.open) show(node.dataset.summary);
  });
  box.addEventListener("close", () => {
    const p = box.querySelector(".terminal");
    if (!box.open && p) p.remove();
  });
})();
