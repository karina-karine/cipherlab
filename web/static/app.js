"use strict";

const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];

const state = {
  ciphers: [],
  lastEncrypt: null,
  outFormat: "hex",
  traceFormat: "hex",
  inputFormat: "text",
  keySource: "hex",
  avTarget: "plaintext",
};

// відтінки трьох основних кольорів палітри (рожевий, сіро-блакитний, теплий сірий)
const COLORS = { AES: "#d9959b", Twofish: "#8fa1b1", Camellia: "#b8a49c", SM4: "#5f7a91", FEAL: "#c45f68" };

async function api(path, body) {
  const opt = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
  const res = await fetch(path, opt);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

function segmented(id, onChange) {
  const box = $(id);
  box.addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    $$("button", box).forEach((x) => x.classList.toggle("on", x === b));
    onChange(b.dataset.v);
  });
}

function busy(btn, on) {
  btn.disabled = on;
  if (on) { btn.dataset.label = btn.textContent; btn.textContent = "Обчислення…"; }
  else if (btn.dataset.label) btn.textContent = btn.dataset.label;
}

function fmt(x, d = 3) { return Number(x).toFixed(d).replace(".", ","); }

/* ---------- ініціалізація ---------- */

function currentCipher() { return state.ciphers.find((c) => c.id === $("#cipher").value); }

function fillKeyBits() {
  const c = currentCipher();
  $("#key-bits").innerHTML = c.key_bits.map((b) => `<option>${b}</option>`).join("");
  $("#feal-rounds-wrap").hidden = c.id !== "feal";
  $("#key").placeholder = "0".repeat(c.key_bits[0] / 4);
  $("#key").value = "";
}

async function init() {
  const data = await api("/api/ciphers");
  state.ciphers = data.ciphers;
  const opts = data.ciphers.map((c) => `<option value="${c.id}">${c.title}</option>`).join("");
  $("#cipher").innerHTML = opts;
  $("#diff-cipher").innerHTML = opts;
  $("#diff-cipher").value = "feal";
  $("#mode").innerHTML = data.modes.map((m) => `<option ${m === "CBC" ? "selected" : ""}>${m}</option>`).join("");
  fillKeyBits();
  renderAbout();
  await generate("#key", Number($("#key-bits").value) / 8);
}

async function generate(target, nbytes) {
  const r = await api("/api/random", { bytes: nbytes });
  $(target).value = r.hex;
}

/* ---------- шифрування ---------- */

function requestBody() {
  const c = currentCipher();
  const body = {
    cipher: c.id,
    key_bits: Number($("#key-bits").value),
    mode: $("#mode").value,
    iv: $("#iv").value.trim(),
    detailed: $("#detailed").checked,
    trace_block: Number($("#trace-block").value) || 0,
  };
  if (state.keySource === "pass") body.passphrase = $("#passphrase").value;
  else body.key = $("#key").value.trim();
  if (c.id === "feal") body.rounds = Number($("#feal-rounds").value);
  return body;
}

function showError(msg) {
  const el = $("#crypt-error");
  el.textContent = msg || "";
  el.hidden = !msg;
}

async function doEncrypt(e) {
  e && e.preventDefault();
  showError("");
  const btn = $("#btn-encrypt");
  busy(btn, true);
  try {
    const body = requestBody();
    body.plaintext = $("#input").value;
    body.input_format = state.inputFormat;
    const r = await api("/api/encrypt", body);
    state.lastEncrypt = r;
    if (r.iv) $("#iv").value = r.iv;
    if (state.keySource === "pass") $("#key").value = r.key;
    $("#decrypted").hidden = true;
    renderOutput();
    renderTrace(r.trace, r);
  } catch (err) {
    showError(err.message);
  } finally {
    busy(btn, false);
  }
}

function renderOutput() {
  const r = state.lastEncrypt;
  if (!r) return;
  const variant = r.variant !== r.cipher ? ` (${r.variant})` : "";
  $("#result-meta").innerHTML =
    `${r.cipher}${variant}, режим ${r.mode}, ${r.rounds} раундів · відкритий текст ${r.plaintext_bytes} Б → ` +
    `${r.blocks} блок(и) по ${r.block_bytes} Б` + (r.iv ? ` · IV <span class="mono">${r.iv}</span>` : "");
  $("#output").textContent = r.ciphertext[state.outFormat];
}

async function doDecrypt() {
  showError("");
  const btn = $("#btn-decrypt");
  busy(btn, true);
  try {
    const body = requestBody();
    body.ciphertext = $("#input").value;
    body.format = state.inputFormat === "text" ? "hex" : state.inputFormat;
    const r = await api("/api/decrypt", body);
    $("#decrypted").hidden = false;
    $("#decrypted-text").textContent = r.plaintext !== null
      ? r.plaintext
      : `(не UTF-8) hex: ${r.plaintext_formats.hex}`;
    renderTrace(r.trace, { cipher: r.cipher, mode: r.mode, decrypt: true });
  } catch (err) {
    showError(err.message);
  } finally {
    busy(btn, false);
  }
}

/* ---------- раунди ---------- */

function bitGrid(hex, maskHex) {
  const bytes = hex.match(/../g).map((h) => parseInt(h, 16));
  const mask = maskHex ? maskHex.match(/../g).map((h) => parseInt(h, 16)) : null;
  let html = `<div class="bits${bytes.length === 8 ? " b64" : ""}">`;
  bytes.forEach((b, i) => {
    for (let j = 7; j >= 0; j--) {
      const one = (b >> j) & 1;
      const chg = mask && ((mask[i] >> j) & 1);
      html += `<i class="${one ? "one" : ""}${chg ? " chg" : ""}"></i>`;
    }
  });
  return html + "</div>";
}

function renderTrace(steps, ctx) {
  state.lastTrace = { steps, ctx };
  const tb = $("#trace-table tbody");
  if (!steps || !steps.length) {
    tb.innerHTML = `<tr><td colspan="4" class="muted">Блок із таким номером відсутній.</td></tr>`;
    return;
  }
  const what = ctx.decrypt ? "розшифрування" : "шифрування";
  let meta = `${ctx.cipher}, ${what}, режим ${ctx.mode}. Показано блок №${$("#trace-block").value}.`;
  if (!ctx.decrypt && ctx.mode === "CTR") meta += " У режимі CTR шифрується лічильник, а не відкритий текст.";
  if (!ctx.decrypt && ctx.mode === "CBC") meta += " На вхід шифру подається P XOR (попередній шифроблок або IV).";
  if (state.traceFormat === "grid")
    meta += `<div class="legend"><span style="--c:#9fb0bf">біт = 1</span><span style="--c:#ece6e3">біт = 0</span><span style="--c:#e3a1a7">змінився відносно попереднього раунду</span></div>`;
  $("#trace-meta").innerHTML = meta;

  tb.innerHTML = steps.map((s) => {
    let view;
    if (state.traceFormat === "bin") view = s.bin;
    else if (state.traceFormat === "grid") view = bitGrid(s.hex, s.changed_mask);
    else view = s.hex.match(/.{1,8}/g).join(" ");
    const rnd = s.kind === "round" ? s.round : (s.kind === "step" && s.round ? `<span class="muted">${s.round}</span>` : "");
    const note = s.note ? ` <span class="muted">(${s.note})</span>` : "";
    const delta = s.changed_bits !== undefined ? s.changed_bits : "";
    return `<tr class="k-${s.kind}"><td>${rnd}</td><td>${s.label}${note}</td><td>${view}</td><td class="num">${delta}</td></tr>`;
  }).join("");
}

/* ---------- графіки (SVG без сторонніх бібліотек) ---------- */

function lineChart(el, series, opts) {
  const W = 900, H = 330, L = 50, R = 120, T = 16, B = 40;
  const maxX = Math.max(...series.map((s) => s.y.length));
  const x = (i) => L + (i - 1) * (W - L - R) / Math.max(1, maxX - 1);
  const y = (v) => T + (1 - v / opts.maxY) * (H - T - B);
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img">`;
  for (let v = 0; v <= opts.maxY + 1e-9; v += opts.stepY) {
    svg += `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="#ece6e3"/>`;
    svg += `<text x="${L - 8}" y="${y(v) + 4}" text-anchor="end">${fmt(v, 1)}</text>`;
  }
  if (opts.ref !== undefined)
    svg += `<line x1="${L}" x2="${W - R}" y1="${y(opts.ref)}" y2="${y(opts.ref)}" stroke="#b8a49c" stroke-dasharray="4 4"/>`;
  const stepX = maxX > 16 ? 4 : 1;
  for (let i = 1; i <= maxX; i += stepX)
    svg += `<text x="${x(i)}" y="${H - B + 18}" text-anchor="middle">${i}</text>`;
  svg += `<text x="${(L + W - R) / 2}" y="${H - 4}" text-anchor="middle">${opts.xLabel}</text>`;
  series.forEach((s, k) => {
    const pts = s.y.map((v, i) => `${x(i + 1)},${y(v)}`).join(" ");
    svg += `<polyline fill="none" stroke="${s.color}" stroke-width="2" points="${pts}"/>`;
    s.y.forEach((v, i) => { svg += `<circle cx="${x(i + 1)}" cy="${y(v)}" r="2.6" fill="${s.color}"><title>${s.name}, раунд ${i + 1}: ${fmt(v)}</title></circle>`; });
    svg += `<rect x="${W - R + 16}" y="${T + 6 + k * 20}" width="12" height="3" fill="${s.color}"/>`;
    svg += `<text x="${W - R + 34}" y="${T + 11 + k * 20}" style="fill:#4f4442">${s.name}</text>`;
  });
  el.innerHTML = svg + "</svg>";
}

function barChart(el, rows) {
  const W = 620, rowH = 22, L = 110, R = 50;
  const H = rows.length * rowH + 10;
  const max = Math.max(...rows.map((r) => r.v));
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img">`;
  rows.forEach((r, i) => {
    const w = (W - L - R) * r.v / max;
    const yy = 5 + i * rowH;
    svg += `<text x="${L - 8}" y="${yy + 14}" text-anchor="end">${r.label}</text>`;
    svg += `<rect x="${L}" y="${yy + 3}" width="${w}" height="${rowH - 8}" rx="3" fill="${r.color}"/>`;
    svg += `<text x="${L + w + 6}" y="${yy + 14}">${fmt(r.v, 0)}</text>`;
  });
  el.innerHTML = svg + "</svg>";
}

/* ---------- аналіз ---------- */

async function runAvalanche() {
  const btn = $("#btn-avalanche");
  busy(btn, true);
  try {
    const r = await api("/api/avalanche", { samples: Number($("#av-samples").value), target: state.avTarget });
    const series = r.results.map((s) => ({ name: s.cipher, y: s.mean, color: COLORS[s.cipher] }));
    lineChart($("#av-chart"), series, { maxY: 0.6, stepY: 0.1, ref: 0.5, xLabel: "Номер раунду" });
    $("#av-table").innerHTML =
      `<tr><th>Алгоритм</th><th class="num">Раундів</th><th class="num">Після 1-го раунду</th>` +
      `<th class="num">Після 2-го раунду</th><th class="num">Раунд повної дифузії</th><th class="num">Вихід (σ)</th></tr>` +
      r.results.map((s) => `<tr><td>${s.cipher} (${s.key_bits} біт)</td><td class="num">${s.rounds.length}</td>` +
        `<td class="num">${fmt(s.mean[0])}</td><td class="num">${fmt(s.mean[1])}</td>` +
        `<td class="num">${s.full_diffusion_round ?? "–"}</td>` +
        `<td class="num">${fmt(s.output_mean)} (${fmt(s.output_stdev)})</td></tr>`).join("");
  } catch (err) { alert(err.message); } finally { busy(btn, false); }
}

async function runDifferential() {
  const btn = $("#btn-diff");
  busy(btn, true);
  try {
    const body = {
      cipher: $("#diff-cipher").value,
      samples: Number($("#diff-samples").value),
      rounds: Number($("#diff-rounds").value),
    };
    const d = $("#diff-delta").value.trim();
    if (d) body.delta = d;
    const r = await api("/api/differential", body);
    const f = $("#feal-f");
    if (r.feal_f) {
      f.hidden = false;
      f.innerHTML = `Функція раунду FEAL: для ${r.feal_f.samples} випадкових входів різниця ` +
        `<span class="mono">${r.feal_f.input_diff}</span> переходить у <span class="mono">${r.feal_f.output_diff}</span> ` +
        `з частотою ${fmt(r.feal_f.probability, 2)}. Саме такий детермінований перехід робить FEAL уразливим.`;
    } else f.hidden = true;
    $("#diff-table").innerHTML =
      `<tr><th>Раунд</th><th>Найчастіша ΔS</th><th class="num">Частота</th><th class="num">Сталих біт</th><th class="num">Середня частка Δ</th></tr>` +
      r.rows.map((x) => `<tr><td>${x.round === "out" ? "вихід" : x.round}</td><td class="mono">${x.top_diff}</td>` +
        `<td class="num">${fmt(x.probability)}</td><td class="num">${x.fixed_bits}</td><td class="num">${fmt(x.mean_hd)}</td></tr>`).join("");
  } catch (err) { alert(err.message); } finally { busy(btn, false); }
}

async function runBenchmark() {
  const btn = $("#btn-bench");
  busy(btn, true);
  try {
    const r = await api("/api/benchmark", { size_kb: 16 });
    barChart($("#bench-chart"), r.results.map((x) => ({
      label: `${x.cipher}-${x.key_bits}`, v: x.kib_per_s, color: COLORS[x.cipher],
    })));
    $("#bench-table").innerHTML =
      `<tr><th>Алгоритм</th><th class="num">Ключ</th><th class="num">Раунди</th><th class="num">КБ/с</th><th class="num">Ключ, мс</th></tr>` +
      r.results.map((x) => `<tr><td>${x.cipher}</td><td class="num">${x.key_bits}</td><td class="num">${x.rounds}</td>` +
        `<td class="num">${fmt(x.kib_per_s, 0)}</td><td class="num">${fmt(x.setup_ms, 3)}</td></tr>`).join("");
  } catch (err) { alert(err.message); } finally { busy(btn, false); }
}

function renderAbout() {
  $("#about-table").innerHTML =
    `<tr><th>Алгоритм</th><th>Рік</th><th>Структура</th><th class="num">Блок, біт</th><th>Ключ, біт</th><th>Примітка</th></tr>` +
    state.ciphers.map((c) => `<tr><td><b>${c.title}</b></td><td>${c.year}</td><td>${c.structure}</td>` +
      `<td class="num">${c.block_bits}</td><td>${c.key_bits.join(" / ")}</td><td>${c.note}</td></tr>`).join("");
}

/* ---------- події ---------- */

function bind() {
  $$(".tab").forEach((t) => t.addEventListener("click", () => {
    $$(".tab").forEach((x) => x.classList.toggle("active", x === t));
    $$(".panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${t.dataset.tab}`));
  }));
  $("#cipher").addEventListener("change", async () => {
    fillKeyBits();
    $("#iv").value = "";
    await generate("#key", Number($("#key-bits").value) / 8);
  });
  $("#key-bits").addEventListener("change", () => generate("#key", Number($("#key-bits").value) / 8));
  $("#mode").addEventListener("change", () => { $("#iv-wrap").hidden = $("#mode").value === "ECB"; });
  $("#gen-key").addEventListener("click", () => generate("#key", Number($("#key-bits").value) / 8));
  $("#gen-iv").addEventListener("click", () => generate("#iv", currentCipher().block_bits / 8));
  $("#crypt-form").addEventListener("submit", doEncrypt);
  $("#btn-decrypt").addEventListener("click", doDecrypt);
  $("#copy-out").addEventListener("click", () => navigator.clipboard.writeText($("#output").textContent));
  $("#use-out").addEventListener("click", () => {
    if (!state.lastEncrypt) return;
    $("#input").value = state.lastEncrypt.ciphertext[state.outFormat];
    $$("#input-format button").forEach((b) => b.classList.toggle("on", b.dataset.v === state.outFormat));
    state.inputFormat = state.outFormat;
  });
  $("#trace-block").addEventListener("change", () => state.lastEncrypt && doEncrypt());
  $("#diff-cipher").addEventListener("change", () => { $("#diff-rounds-wrap").hidden = $("#diff-cipher").value !== "feal"; });

  segmented("#out-format", (v) => { state.outFormat = v; renderOutput(); });
  segmented("#input-format", (v) => { state.inputFormat = v; });
  segmented("#trace-format", (v) => {
    state.traceFormat = v;
    if (state.lastTrace) renderTrace(state.lastTrace.steps, state.lastTrace.ctx);
  });
  segmented("#key-source", (v) => {
    state.keySource = v;
    $("#key-hex-wrap").hidden = v !== "hex";
    $("#pass-wrap").hidden = v !== "pass";
  });
  segmented("#av-target", (v) => { state.avTarget = v; });
  $("#btn-avalanche").addEventListener("click", runAvalanche);
  $("#btn-diff").addEventListener("click", runDifferential);
  $("#btn-bench").addEventListener("click", runBenchmark);
}

bind();
init().catch((e) => showError(e.message));
