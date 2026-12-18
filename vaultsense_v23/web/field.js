"use strict";
/* Procedural screen artwork. No inputs from files, logs or endpoints. */
(() => {
  const doc = document.documentElement,
    screen = document.querySelector("#sign"),
    movie = document.querySelector("#intro");
  const rainA = screen.querySelector("canvas"),
    rainB = movie.querySelector("canvas"),
    banner = document.querySelector(".globe");
  const sin = Math.sin,
    cos = Math.cos,
    T = 2 * Math.PI;

  const lowPower = (navigator.hardwareConcurrency || 2) <= 2 || (navigator.deviceMemory || 4) <= 2;
  const dialog = document.getElementById("details");
  let id = 0,
    above = true,
    last = 0,
    t = 0,
    when = 0,
    activeLayer = null;
  let quality = lowPower ? 0.79 : 1,
    lag = 0,
    healthy = 0;
  let seed = 331;
  const rand = () => ((seed = (seed * 16807) % 2147483647) - 1) / 2147483646;
  const symbols = "01FF//01{}:=>>$*+-A79013B4E56C78DA90<.[]_|";
  const pool = Array.from({ length: 172 }, () => [rand(), rand(), rand(), rand()]);
  const glyphs = document.createElement("canvas");
  glyphs.width = 16 * symbols.length;
  glyphs.height = 24 * 4;
  const pen = glyphs.getContext("2d");
  if (!pen) return;
  for (let row = 0; row < 4; row++) {
    pen.font = "bold 16px monospace";
    pen.fillStyle = ["#16a143", "#18d965", "#4bff8b", "#dbffe7"][row];
    if (row >= 2) {
      pen.shadowBlur = 6;
      pen.shadowColor = "#00fc59";
    }
    for (let i = 0; i < symbols.length; i++) pen.fillText(symbols[i], i * 16 + 3, 17 + 24 * row);
  }

  // Immutable strips keep the light trails smooth without repainting each glyph.
  const strips = document.createElement("canvas");
  strips.width = 16 * pool.length;
  strips.height = 24 * 23;
  const ink = strips.getContext("2d");
  if (!ink) return;
  pool.forEach(([a, b, d, e], i) => {
    const length = 6 + Math.floor(21 * e);
    for (let j = 0; j < length; j++) {
      const key = (i * 83 + Math.floor(e * 541) + j * 17) % symbols.length;
      const shade = j === 0 ? 3 : j === 1 ? 2 : b > 0.62 ? 1 : 0;
      ink.globalAlpha = (j === 0 ? 0.96 : 0.88 * (1 - j / length) ** 1.34) * (0.48 + 0.5 * b);
      ink.drawImage(glyphs, key * 16, shade * 24, 16, 24, i * 16, 528 - 19 * j, 16, 24);
    }
  });
  function digital(c, w, h, t, head) {
    const step = head ? 15 : 17;
    const count = Math.min(pool.length, Math.floor(w / step) + 1);
    c.globalAlpha = head ? (lowPower ? 0.32 : 0.52) : 1;
    for (let i = 0; i < count; i++) {
      const [a, b, d, e] = pool[i],
        cell = step * (0.66 + 0.26 * b),
        height = cell * 29;
      const x = i * step + step * a * 0.7;
      const y = (h + height) * ((a + t * (0.055 + d * 0.112)) % 1);
      if (!head) c.globalAlpha = Math.max(0.15, 0.95 - 0.65 * (y / h) ** 1.8);
      c.drawImage(strips, 16 * i, 0, 16, 552, x, y - height, cell * 0.94, height);
    }
    c.globalAlpha = 1;
  }
  // On a small VM, draw the rain once. Each strip repeats seamlessly and
  // moves independently without a full-window JavaScript paint loop.
  function installStrips() {
    if (!lowPower) return false;
    const group = document.createElement("div");
    group.className = "rain-streams";
    const pieces = Math.min(9, Math.max(3, Math.round(innerWidth / 164)));
    for (let index = 0; index < pieces; index++) {
      const tile = document.createElement("canvas");
      tile.width = 148;
      tile.height = 1280;
      const ctx = tile.getContext("2d");
      if (!ctx) return false;
      for (let j = 0; j < 10; j++) {
        const col = index * 10 + j;
        const [x, y, d, e] = pool[col];
        const h = 280 + d * 104,
          top = y * 640;
        ctx.globalAlpha = 0.37 + 0.36 * e;
        for (let repeat = -1; repeat <= 1; repeat++) {
          ctx.drawImage(strips, col * 16, 0, 16, 552, j * 14.8 + 2 * x, top + repeat * 640 - h, 11, h);
        }
      }
      // Copy exactly the same first half including clipped strokes, preventing
      // any seam when the compositor returns to its initial position.
      ctx.globalAlpha = 1;
      ctx.drawImage(tile, 0, 0, 148, 640, 0, 640, 148, 640);
      group.append(tile);
    }
    rainA.hidden = true;
    rainA.after(group);
    return true;
  }
  const cachedRain = installStrips();
  const dots = [];
  for (let j = 1; j < 47; j++) {
    const v = T * (j / 94 - 0.25),
      m = Math.round(cos(v) * 92);
    for (let i = 0; i < m; i++) {
      const u = (T * i) / m + 0.024 * (j % 2);
      const layer =
        sin(5 * u + sin(v * 8)) +
        cos(3 * u + 4 * v + cos(7 * u) * 0.8) +
        sin(8 * v + 1.3 * u) +
        rand() * 0.72;
      if (layer > -0.49 || i % 5 === 0)
        dots.push([sin(u) * cos(v), sin(v), cos(u) * cos(v), layer > 1 ? 1 : 0.53]);
    }
  }
  const lines = Array.from({ length: 14 }, (_, i) => {
    const b = (T * i) / 16,
      lat = (i - 11) * 0.43;
    const points = new Float32Array(49 * 3);
    for (let j = 0; j <= 48; j++) {
      const a = (T * j) / 48,
        v =
          i < 8
            ? [sin(a) * cos(b), cos(a), sin(a) * sin(b)]
            : [sin(a) * cos(lat), sin(lat), cos(a) * cos(lat)];
      points.set(v, j * 3);
    }
    return points;
  });
  function globe(c, w, h, t) {
    c.save();
    const compact = lowPower && innerWidth >= 820;
    let x = w * (compact ? 0.568 : w < 575 ? 0.86 : 0.811),
      y = h * 0.53;
    const r = Math.min(w * (compact ? 0.3 : 0.132), h * 0.49);
    const angle = t * 0.41,
      s = sin(angle),
      q = cos(angle);
    const sky = c.createRadialGradient(x, y, 0, x, y, r * 1.8);
    sky.addColorStop(0, "#063421");
    sky.addColorStop(0.48, "#00c65324");
    sky.addColorStop(0.58, "#05ff6427");
    sky.addColorStop(1, "#00ed4f00");
    c.fillStyle = sky;
    c.fillRect(0, 0, w, h);
    c.translate(x, y);
    c.rotate(-0.19);
    c.lineWidth = 0.83;
    for (let j = 0; j < 3; j++) {
      c.strokeStyle = ["#59ff917d", "#28ff6938", "#28ff6933"][j];
      c.setLineDash([[], [1.6, 3], [16, 9, 31, 40]][j]);
      c.beginPath();
      c.arc(0, 0, r * (1 + j * 0.12), t * (0.3 - j * 0.36), t * (0.3 - j * 0.36) + T);
      c.stroke();
    }
    c.setLineDash([]);
    c.lineWidth = 0.58;

    c.strokeStyle = "#39f87944";
    c.beginPath();
    for (const l of lines) {
      for (let i = 0; i < l.length; i += 3) {
        const px = (l[i] * q - l[i + 2] * s) * r,
          py = (l[i + 1] * 0.952 + (l[i + 2] * q + l[i] * s) * 0.306) * r;
        if (i === 0) c.moveTo(px, py);
        else c.lineTo(px, py);
      }
    }
    c.stroke();
    c.fillStyle = "#60ff91";
    const sweep = 0.86 * sin(t * 1.51);
    for (const [dx, dy, dz, k] of dots) {
      const ax = dx * q - dz * s,
        az = dz * q + dx * s,
        ay = dy * 0.952 + az * 0.306,
        z = az * 0.952 - dy * 0.306;
      if (z < -0.025) continue;
      let a = Math.abs(ay - sweep);
      c.globalAlpha = Math.min(1, 0.24 + k * (0.48 + 0.36 * (1 - z)) + (a < 0.09 ? 0.41 : 0));
      const size = (0.78 + 0.95 * k) * (r / 90) ** 0.5;
      c.fillRect(ax * r, ay * r, size, size);
    }
    c.globalAlpha = 1;
    c.save();
    c.beginPath();
    c.arc(0, 0, r, 0, T);
    c.clip();
    const g = c.createLinearGradient(0, (sweep - 0.22) * r, 0, sweep * r);
    g.addColorStop(0, "#05f46000");
    g.addColorStop(0.93, "#4aff883d");
    g.addColorStop(1, "#abffbeac");
    c.fillStyle = g;
    c.fillRect(-r, (sweep - 0.22) * r, r * 2, 0.22 * r);
    c.restore();
    for (let j = 0; j < 3; j++) {
      c.save();
      c.rotate([0.1, 0.57, -0.62][j]);
      const a = t * (j % 2 ? -1 : 1) * (1.7 + j * 0.32) + j * 2.42,
        rx = r * (1.73 - j * 0.14),
        ry = r * (0.28 + j * 0.06);
      c.strokeStyle = "#51ff8566";
      c.lineWidth = 0.85;
      c.beginPath();
      c.ellipse(0, 0, rx, ry, 0, 0, T);
      c.stroke();
      for (let i = 1; i < 14; i++) {
        const b = a - i * 0.092;
        c.globalAlpha = (1 - i / 14) ** 2;
        c.lineWidth = 2.2;
        c.strokeStyle = "#41ff91";
        c.beginPath();
        c.ellipse(0, 0, rx, ry, 0, b, b + 0.094);
        c.stroke();
      }
      c.globalAlpha = 1;
      c.fillStyle = "#eaffeb";
      c.shadowBlur = lowPower ? 0 : 6;
      c.shadowColor = "#0cff85";
      c.beginPath();
      c.arc(cos(a) * rx, sin(a) * ry, 2.6, 0, T);
      c.fill();
      c.restore();
    }
    c.restore();
  }
  function draw(el, t) {
    let w = el.clientWidth,
      h = el.clientHeight;
    if (w === 0 || h === 0) return;
    const head = el === banner;
    const scale =
      Math.min(
        head ? 1.46 : 1,
        (head ? 1450 : lowPower ? 1160 : 1340) / w,
        (head ? 400 : lowPower ? 740 : 860) / h,
      ) * quality;
    let cw = Math.round(w * scale),
      ch = Math.round(h * scale);
    if (el.width !== cw || el.height !== ch) {
      el.width = cw;
      el.height = ch;
    }
    const c = el.getContext("2d");
    if (!c) return;
    c.setTransform(scale, 0, 0, scale, 0, 0);
    c.clearRect(0, 0, w + 1, h + 1);
    digital(c, w, h, t, head);
    if (head && document.body.dataset.view === "home") globe(c, w, h, t);
  }

  function layer() {
    if (document.hidden || dialog.open) return null;
    if (!movie.hidden) return movie.classList.contains("no-film") ? rainB : null;
    if (!screen.hidden) return cachedRain ? null : rainA;
    return above ? banner : null;
  }
  function start(force = false) {
    const target = layer();
    if (!force && activeLayer === target && id) return;
    if (id) cancelAnimationFrame(id);
    activeLayer = target;
    id = last = when = 0;
    if (target) id = requestAnimationFrame(frame);
  }
  function frame(now) {
    id = 0;
    if (!activeLayer || document.hidden || dialog.open) return;
    const still = doc.classList.contains("still");
    if (now >= when - 1 || still) {
      let dt = last ? Math.max(0, now - last) : 0;
      if (dt > 55) {
        lag++;
        healthy = 0;
      } else if (dt > 0 && dt < 39) {
        healthy++;
        lag = Math.max(0, lag - 1);
      }
      if (lag >= 7) {
        quality = Math.max(0.54, quality - 0.125);
        lag = 0;
      }
      if (healthy >= 180) {
        quality = Math.min(lowPower ? 0.79 : 1, quality + 0.09);
        healthy = 0;
      }
      if (!still) t += Math.min(dt, 66) / 1000;
      draw(activeLayer, still ? 2.4 : t);
      last = now;
      const interval = 1000 / (lowPower || quality < 0.93 ? 30 : 60);
      when = when && now - when < interval ? when + interval : now + interval;
    }
    if (!still) id = requestAnimationFrame(frame);
  }
  if (window.IntersectionObserver)
    new IntersectionObserver(([item]) => {
      above = item.isIntersecting;
      start();
    }).observe(banner);
  if (window.ResizeObserver) {
    const r = new ResizeObserver(() => start(true));
    for (const el of [banner, rainA, rainB]) r.observe(el);
  } else window.addEventListener("resize", () => start(true));
  document.addEventListener("visibilitychange", () => start(true));
  dialog.addEventListener("close", () => start(true));
  document.addEventListener("vault:dialog", () => start());
  document.addEventListener("vault:field", () => start(true));
  document.addEventListener("vault:locked", () => start(true));
  let previous = "";
  document.addEventListener("vault:view", () => {
    const page = document.body.dataset.view;
    if (previous !== page || activeLayer !== layer()) start(true);
    previous = page;
  });
  start();
})();
