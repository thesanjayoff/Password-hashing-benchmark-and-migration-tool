const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => Array.from(document.querySelectorAll(selector));

const state = {
  latestRun: null,
  policy: null,
};

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function fmt(value, digits = 0) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "—";
  return Number(value).toLocaleString(undefined, {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  });
}

function setStatus(id, text, kind = "") {
  const element = $(id);
  element.textContent = text;
  element.className = `status ${kind}`.trim();
}

let toastTimer = null;
function toast(message, error = false) {
  const element = $("#toast");
  element.textContent = message;
  element.classList.toggle("error", error);
  element.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => element.classList.remove("show"), 5000);
}

async function api(path, options = {}) {
  const headers = { "X-Kadavuchol": "1", ...(options.headers || {}) };
  let body = options.body;
  if (body && !(body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }
  const response = await fetch(path, { ...options, headers, body });
  const text = await response.text();
  let payload = {};
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = { detail: text };
    }
  }
  if (!response.ok) {
    const detail = Array.isArray(payload.detail)
      ? payload.detail.map((item) => item.msg || item).join("; ")
      : payload.detail || `request failed (${response.status})`;
    throw new Error(detail);
  }
  return payload;
}

function paramsLabel(measurement) {
  const entries = Object.entries(measurement.params || {});
  return entries.length ? entries.map(([key, value]) => `${key}=${value}`).join(" · ") : "default parameters";
}

function renderPolicy(policy) {
  if (!policy) return;
  state.policy = policy;
  const pill = $("#policy-pill");
  pill.textContent = `policy ${policy.version}`;
  pill.className = policy.warnings && policy.warnings.length ? "pill warn" : "pill";
  $("#policy-version").textContent = `v${policy.version}`;
  $("#hero-policy").textContent = policy.version;
  $("#hero-reviewed").textContent = policy.review_due ? `review due ${policy.review_due}` : "no review date";

  const order = ["argon2id", "scrypt", "bcrypt", "pbkdf2_sha256", "pbkdf2_sha512"];
  $("#policy-algorithms").innerHTML = order
    .filter((name) => policy.algorithms[name])
    .map((name, index) => {
      const item = policy.algorithms[name];
      const params = item.recommended
        ? Object.entries(item.recommended).map(([key, value]) => `${key}=${value}`).join(", ")
        : "policy defaults";
      return `<li><span class="idx">${String(index + 1).padStart(2, "0")}</span><span><strong>${escapeHtml(
        name
      )}</strong><br><span class="muted">${escapeHtml(params)}</span></span></li>`;
    })
    .join("");

  const password = policy.password_policy || {};
  const facts = [
    ["Minimum single-factor", password.min_length_single_factor],
    ["Minimum with MFA", password.min_length_with_mfa],
    ["Maximum supported", password.max_length_supported],
    ["Composition rules", password.composition_rules],
    ["Rotation", password.periodic_rotation],
  ];
  $("#policy-password").innerHTML = facts
    .map(
      ([label, value]) =>
        `<div><dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value === undefined || value === null ? "—" : value)}</dd></div>`
    )
    .join("");

  const warnings = policy.warnings || [];
  $("#policy-warnings").innerHTML = warnings.length
    ? warnings.map((warning) => `<li>${escapeHtml(warning)}</li>`).join("")
    : '<li class="muted">No policy warnings.</li>';
}

function renderRun(run) {
  if (!run) return;
  state.latestRun = run;
  const measurements = run.measurements || [];
  $("#hero-run").textContent = measurements.length ? `${measurements.length} algorithms` : "none yet";
  $("#hero-host").textContent = run.host && run.host.platform ? run.host.platform : run.created_at || "";
  $("#bench-empty").hidden = measurements.length > 0;

  const body = $("#bench-table tbody");
  body.innerHTML = measurements
    .map((item) => {
      const memory = item.memory_peak_mib === null || item.memory_peak_mib === undefined ? "—" : `${fmt(item.memory_peak_mib, 1)} MiB`;
      return `<tr>
        <td>${escapeHtml(item.name)}</td>
        <td class="num">${fmt(item.p50_ms, 1)} ms</td>
        <td class="num">${fmt(item.p95_ms, 1)} ms</td>
        <td class="num">${fmt(item.hashes_per_second, 1)}</td>
        <td class="num">${memory}</td>
      </tr>`;
    })
    .join("");

  drawChart(measurements);
}

function drawChart(measurements) {
  const canvas = $("#bench-chart");
  if (!canvas) return;
  if (!measurements.length) {
    const context = canvas.getContext("2d");
    context.clearRect(0, 0, canvas.width, canvas.height);
    return;
  }
  const dpr = window.devicePixelRatio || 1;
  const width = Math.max(canvas.clientWidth || 720, 320);
  const height = 260;
  canvas.width = Math.round(width * dpr);
  canvas.height = Math.round(height * dpr);
  const context = canvas.getContext("2d");
  context.setTransform(dpr, 0, 0, dpr, 0, 0);
  context.clearRect(0, 0, width, height);

  const padding = { top: 20, right: 20, bottom: 56, left: 52 };
  const innerW = width - padding.left - padding.right;
  const innerH = height - padding.top - padding.bottom;
  const values = measurements.map((item) => Math.max(item.p95_ms, 0.01));
  const maximum = Math.max(...values);
  const colors = ["#9be564", "#7fc8f8", "#f2b84b", "#c6a0f6", "#ff9e80"];

  context.font = "10px 'Cascadia Code', Consolas, monospace";
  context.textAlign = "right";
  context.textBaseline = "middle";
  for (let step = 0; step <= 4; step += 1) {
    const y = padding.top + (innerH * step) / 4;
    const value = maximum * (1 - step / 4);
    context.strokeStyle = "rgba(226,238,224,0.09)";
    context.beginPath();
    context.moveTo(padding.left, y);
    context.lineTo(width - padding.right, y);
    context.stroke();
    context.fillStyle = "rgba(148,163,154,0.8)";
    context.fillText(`${fmt(value, value < 10 ? 1 : 0)} ms`, padding.left - 8, y);
  }

  const slot = innerW / measurements.length;
  const barWidth = Math.min(74, slot * 0.56);
  measurements.forEach((item, index) => {
    const x = padding.left + slot * index + (slot - barWidth) / 2;
    const ratio = Math.max(item.p95_ms, 0.01) / maximum;
    const barHeight = Math.max(innerH * ratio, 3);
    const y = padding.top + innerH - barHeight;
    const color = colors[index % colors.length];
    context.fillStyle = color;
    context.globalAlpha = 0.86;
    context.fillRect(x, y, barWidth, barHeight);
    context.globalAlpha = 1;
    context.fillStyle = "#e8eee6";
    context.textAlign = "center";
    context.textBaseline = "bottom";
    context.font = "10px 'Cascadia Code', Consolas, monospace";
    context.fillText(`${fmt(item.p95_ms, 1)} ms`, x + barWidth / 2, y - 4);
    context.save();
    context.translate(x + barWidth / 2, height - padding.bottom + 12);
    context.rotate(-0.42);
    context.textAlign = "right";
    context.textBaseline = "middle";
    context.fillStyle = "rgba(232,238,230,0.78)";
    context.fillText(item.algorithm, 0, 0);
    context.restore();
  });

  context.strokeStyle = "rgba(226,238,224,0.22)";
  context.beginPath();
  context.moveTo(padding.left, padding.top + innerH);
  context.lineTo(width - padding.right, padding.top + innerH);
  context.stroke();
}

function renderRecommendation(report) {
  const container = $("#rec-results");
  const items = (report.recommendations || []).slice(0, 3);
  if (!items.length) {
    container.innerHTML = '<p class="hint">No option met the constraints. Widen the budget or relax FIPS.</p>';
    return;
  }
  container.innerHTML = items
    .map((item) => {
      const params = Object.entries(item.params || {})
        .map(([key, value]) => `${key}=${value}`)
        .join(" · ");
      const measured =
        item.measured_p95_ms !== null && item.measured_p95_ms !== undefined
          ? `<li>measured p95 ${fmt(item.measured_p95_ms, 1)} ms</li>`
          : "";
      const rationale = (item.rationale || []).slice(0, 2).map((line) => `<li>${escapeHtml(line)}</li>`).join("");
      const tradeoff = (item.tradeoffs || [])[0];
      return `<article class="card">
        <div class="card-top">
          <h3>${escapeHtml(item.algorithm)}</h3>
          <span class="rank">#${item.rank} · score ${item.score}</span>
        </div>
        <p class="params">${escapeHtml(params || "policy defaults")}</p>
        <ul>${rationale}${measured}${tradeoff ? `<li>${escapeHtml(tradeoff)}</li>` : ""}</ul>
        <span class="fit">${escapeHtml(item.fit)}</span>
      </article>`;
    })
    .join("");
}

function renderAudit(report) {
  const summary = $("#audit-summary");
  const metrics = [
    ["Rows scanned", report.rows_scanned, ""],
    ["Rehash required", report.rehash_required, report.rehash_required ? "warn" : ""],
    ["Duplicates", report.duplicate_hashes, ""],
    ["Malformed", report.malformed, report.malformed ? "bad" : ""],
    ["Plaintext suspected", report.plaintext_suspected, report.plaintext_suspected ? "bad" : ""],
    ["Unsupported", report.unsupported, ""],
  ];
  summary.className = "audit-summary";
  summary.innerHTML = metrics
    .map(
      ([label, value, kind]) =>
        `<div class="metric ${kind}"><span>${escapeHtml(label)}</span><strong>${fmt(value)}</strong></div>`
    )
    .join("");

  const rows = Object.entries(report.by_scheme || {}).sort((a, b) => b[1] - a[1]);
  $("#audit-table tbody").innerHTML = rows
    .map(
      ([scheme, count]) =>
        `<tr><td>${escapeHtml(scheme)}</td><td class="num">${fmt(count)}</td><td class="muted">${escapeHtml(
          (report.migration_targets || {})[scheme] || "review"
        )}</td></tr>`
    )
    .join("");

  const notes = [];
  (report.warnings || []).forEach((warning) => notes.push(warning));
  (report.notes || []).forEach((note) => notes.push(note));
  if (report.samples && Object.keys(report.samples).length) {
    Object.entries(report.samples).forEach(([scheme, values]) => {
      notes.push(`Masked samples (${scheme}): ${values.join(", ")}`);
    });
  }
  $("#audit-notes").innerHTML = notes.length
    ? notes.map((note) => `<div class="note">${escapeHtml(note)}</div>`).join("")
    : "";
}

async function loadState() {
  try {
    const payload = await api("/api/state");
    renderPolicy(payload.policy);
    renderRun(payload.latest_run);
  } catch (error) {
    toast(error.message, true);
  }
}

$("#bench-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const algorithms = $$("#algorithm-grid input:checked").map((input) => input.value);
  if (!algorithms.length) {
    toast("Select at least one algorithm.", true);
    return;
  }
  const button = event.submitter;
  button.disabled = true;
  setStatus("#bench-status", "measuring", "busy");
  try {
    const payload = await api("/api/benchmark", {
      method: "POST",
      body: {
        algorithms,
        samples: Number($("#bench-samples").value),
        concurrency: Number($("#bench-concurrency").value),
        memory: $("#bench-memory").checked,
      },
    });
    renderRun(payload.run);
    setStatus("#bench-status", "complete", "ok");
    toast("Benchmark saved locally.");
  } catch (error) {
    setStatus("#bench-status", "failed", "error");
    toast(error.message, true);
  } finally {
    button.disabled = false;
  }
});

$("#rec-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  setStatus("#rec-status", "ranking", "busy");
  try {
    const report = await api("/api/recommend", {
      method: "POST",
      body: {
        latency_budget_ms: Number($("#rec-latency").value),
        memory_budget_mib: Number($("#rec-memory").value),
        peak_logins_per_second: Number($("#rec-peak").value),
        fips_required: $("#rec-fips").checked,
        long_passwords: $("#rec-long").checked,
      },
    });
    renderRecommendation(report);
    setStatus("#rec-status", "ranked", "ok");
  } catch (error) {
    setStatus("#rec-status", "failed", "error");
    toast(error.message, true);
  } finally {
    button.disabled = false;
  }
});

$("#audit-file").addEventListener("change", (event) => {
  const file = event.target.files[0];
  $("#audit-filename").textContent = file ? `${file.name} · ${fmt(file.size / 1024, 1)} KiB` : "CSV, TSV, JSON, or JSONL · max 25 MiB";
});

$("#audit-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = $("#audit-file").files[0];
  if (!file) {
    toast("Choose a dump first.", true);
    return;
  }
  const button = event.submitter;
  button.disabled = true;
  setStatus("#audit-status", "classifying", "busy");
  const form = new FormData();
  form.append("file", file);
  form.append("show_samples", $("#audit-samples").checked ? "true" : "false");
  const column = $("#audit-column").value.trim();
  if (column) form.append("column", column);
  try {
    const report = await api("/api/audit", { method: "POST", body: form });
    renderAudit(report);
    setStatus("#audit-status", "complete", "ok");
  } catch (error) {
    setStatus("#audit-status", "failed", "error");
    toast(error.message, true);
  } finally {
    button.disabled = false;
  }
});

window.addEventListener("resize", () => {
  if (state.latestRun) drawChart(state.latestRun.measurements || []);
});

loadState();
