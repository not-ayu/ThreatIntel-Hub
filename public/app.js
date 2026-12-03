const el = (id) => document.getElementById(id);
const state = {
  mode: "DEMO",
  historyQuery: "",
  currentView: "investigate",
  records: [],
  details: new Map(),
  days: 14,
  filter: null,
  current: null,
  dataRun: 0,
  historyRun: 0,
  openRun: 0,
  session: 0,
  loading: false,
};
const providerNames = { virustotal: "VirusTotal", otx: "AlienVault OTX", abuseipdb: "AbuseIPDB" };
const COLORS = {
  ink: "#141416",
  mute: "#5c5c63",
  line: "#e4e4e8",
  orange: "#d97757",
  blue: "#3f66e8",
  sky: "#38bdf8",
  grey: "#c9c9cf",
  green: "#2f9e6e",
  amber: "#e5a128",
  red: "#d6455d",
};
const DAY = 86400000;
const THEME_STORAGE_KEY = "threatintel-theme";
let themeTransitionTimer;

function applyTheme(theme, persist = false, animate = true) {
  const nextTheme = theme === "dark" ? "dark" : "light";
  const root = document.documentElement;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (animate && !reduceMotion) {
    window.clearTimeout(themeTransitionTimer);
    root.classList.add("theme-transition");
    themeTransitionTimer = window.setTimeout(() => root.classList.remove("theme-transition"), 280);
  }
  root.dataset.theme = nextTheme;
  document
    .querySelector('meta[name="theme-color"]')
    ?.setAttribute("content", nextTheme === "dark" ? "#100d0a" : "#f4f4f5");
  for (const id of ["theme-toggle", "theme-toggle-login"]) {
    const toggle = el(id);
    if (!toggle) continue;
    const darkModeOn = nextTheme === "dark";
    toggle.textContent = darkModeOn ? "Light mode" : "Dark mode";
    toggle.setAttribute("aria-label", `Switch to ${darkModeOn ? "light" : "dark"} mode`);
    toggle.setAttribute("aria-pressed", String(darkModeOn));
  }
  if (persist) {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, nextTheme);
    } catch {
      // Theme still changes for this page even when storage is unavailable.
    }
  }
}

let savedTheme = "light";
try {
  savedTheme = window.localStorage.getItem(THEME_STORAGE_KEY) === "dark" ? "dark" : "light";
} catch {
  // Use the default light theme when browser storage is unavailable.
}
applyTheme(savedTheme, false, false);

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has("content-type")) headers.set("content-type", "application/json");
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15_000);
  try {
    const response = await fetch(path, {
      ...options,
      headers,
      credentials: "same-origin",
      signal: controller.signal,
    });
    if (response.status === 204) return null;
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      // An expired session sends the user back to sign in.
      if (response.status === 401 && !path.startsWith("/api/auth/")) {
        resetWorkspace();
        showError(el("login-error"), "Your session ended. Sign in again.");
      }
      const error = new Error(payload.message || `Request failed (${response.status}).`);
      error.status = response.status;
      throw error;
    }
    return payload;
  } catch (error) {
    if (error.name === "AbortError")
      throw new Error("The request took too long. Try again.", { cause: error });
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined && text !== null) element.textContent = String(text);
  return element;
}

function svg(tag, attrs = {}, ...children) {
  const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) element.setAttribute(key, String(value));
  element.append(...children);
  return element;
}

function chart(width, height, label, className = "chart") {
  return svg("svg", {
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": label,
    class: className,
  });
}

function button(text, className, onClick) {
  const element = node("button", className, text);
  element.type = "button";
  element.addEventListener("click", onClick);
  return element;
}

function showError(target, message = "") {
  target.textContent = message;
}

function statusClass(status) {
  if (["PARTIAL", "NOT_CONFIGURED", "RATE_LIMITED", "TIMEOUT"].includes(status)) return "partial";
  if (status === "FAILED" || status === "PROVIDER_ERROR") return "failed";
  if (status === "DEMO") return "demo";
  return "";
}

const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;
const pretty = (text) => String(text || "UNKNOWN").replaceAll("_", " ");
const iocKey = (item) => item.ioc.normalised || item.ioc.value;
const isHigh = (item) => item.band === "HIGH_RISK" || item.band === "CRITICAL";
const isSuspicious = (item) => item.band === "SUSPICIOUS";
const isPartial = (item) => item.status === "PARTIAL" || item.status === "FAILED";
// A partial lookup is never counted as clean.
const isClean = (item) =>
  (item.band === "CLEAN" || item.band === "LOW_RISK") &&
  !isPartial(item) &&
  item.verdict !== "UNKNOWN";

function bandColor(band) {
  if (band === "CLEAN" || band === "LOW_RISK") return COLORS.green;
  if (band === "SUSPICIOUS") return COLORS.amber;
  if (band === "HIGH_RISK" || band === "CRITICAL") return COLORS.red;
  return COLORS.blue;
}

/* ---------- views and session ---------- */

function setAuthenticated(authed) {
  el("login-gate").classList.toggle("hidden", authed);
  el("workspace-view").classList.toggle("hidden", !authed);
  document.querySelector(".sidebar").classList.toggle("hidden", !authed);
  document.querySelector(".topbar").classList.toggle("hidden", !authed);
}

function resetWorkspace() {
  state.session += 1;
  state.records = [];
  state.details.clear();
  state.current = null;
  state.filter = null;
  state.historyQuery = "";
  state.loading = false;
  el("history-search").value = "";
  el("ioc-input").value = "";
  for (const id of [
    "recent-list",
    "history-list",
    "summary-cards",
    "stat-cards",
    "total-card",
    "insight-card",
    "diverge-chart",
    "type-chart",
    "response-chart",
    "flow-chart",
    "rhythm-chart",
    "provider-chart",
    "context-chart",
    "streak-chart",
    "streak-stats",
  ])
    el(id).replaceChildren();
  for (const id of ["investigation-error", "recent-error", "history-error"]) showError(el(id));
  clearResult();
  showView("investigate");
  setAuthenticated(false);
}

function showView(view) {
  state.currentView = view;
  el("investigate-view").classList.toggle("hidden", view !== "investigate");
  el("result-view").classList.toggle("hidden", view !== "result");
  el("history-view").classList.toggle("hidden", view !== "history");
  el("range").classList.toggle("hidden", view !== "investigate");
  for (const [id, name] of [
    ["nav-investigate", "investigate"],
    ["nav-result", "result"],
    ["nav-history", "history"],
  ]) {
    el(id).classList.toggle("active", view === name);
    if (view === name) el(id).setAttribute("aria-current", "page");
    else el(id).removeAttribute("aria-current");
  }
  const data = state.current;
  const titles = {
    investigate: ["Overview", "Everything you checked, at a glance"],
    history: [
      "Investigation history",
      "Deleting an investigation does not purge the shared provider cache.",
    ],
    result: data
      ? [
          data.ioc.value,
          `${data.ioc.type} · ${new Date(data.createdAt).toLocaleString()} · ${pretty(data.status).toLowerCase()}`,
        ]
      : ["Result", "Your latest assessment shows up here"],
  };
  el("page-title").textContent = titles[view][0];
  el("page-sub").textContent = titles[view][1];
}

function setView(view) {
  showView(view);
  window.scrollTo({ top: 0 });
  if (view === "history") void loadHistory(state.historyQuery);
  if (view === "investigate") void loadDashboard();
}

/* ---------- shared chart pieces ---------- */

function smoothPath(points) {
  let path = `M${points[0][0]} ${points[0][1]}`;
  for (let i = 1; i < points.length; i += 1) {
    const [x1, y1] = points[i - 1];
    const [x2, y2] = points[i];
    const middle = (x1 + x2) / 2;
    path += `C${middle} ${y1} ${middle} ${y2} ${x2} ${y2}`;
  }
  return path;
}

function areaChart(values, color, label, width = 240, height = 60) {
  const root = chart(width, height, label);
  const data = values.length > 1 ? values : [values[0] || 0, values[0] || 0];
  const top = Math.max(1, ...data);
  const points = data.map((v, i) => [
    4 + (i * (width - 8)) / (data.length - 1),
    height - 5 - (v / top) * (height - 12),
  ]);
  const line = smoothPath(points);
  const last = points[points.length - 1];
  root.append(
    svg("path", { d: `${line}L${width - 4} ${height}L4 ${height}Z`, fill: color, opacity: 0.13 }),
    svg("path", {
      d: line,
      fill: "none",
      stroke: color,
      "stroke-width": 2.5,
      class: "draw",
      pathLength: 100,
    }),
    svg("circle", { cx: last[0], cy: last[1], r: 3.5, fill: color }),
  );
  return root;
}

function thinBars(items, label, slots = items.length) {
  const width = 1100;
  const height = 110;
  const root = chart(width, height, label);
  const top = Math.max(1, ...items.map((item) => item.value));
  const step = width / Math.max(items.length, slots);
  items.forEach((item, i) => {
    const h = item.value ? Math.max(8, (item.value / top) * (height - 4)) : 3;
    const bar = svg("rect", {
      x: i * step + step / 2 - 2,
      y: height - h,
      width: 4,
      height: h,
      rx: 2,
      class: "grow",
      fill: item.value ? item.color : COLORS.grey,
    });
    bar.append(svg("title", {}, item.title));
    root.append(bar);
  });
  return root;
}

function donut(parts, center, caption) {
  const root = chart(
    140,
    140,
    parts.map((p) => `${p.name} ${p.text}`).join(", ") || "No data",
    "donut",
  );
  const total = parts.reduce((sum, p) => sum + p.value, 0);
  root.append(
    svg("circle", {
      cx: 70,
      cy: 70,
      r: 55,
      fill: "none",
      class: "chart-track",
      "stroke-width": 17,
    }),
  );
  let offset = 0;
  for (const part of parts) {
    if (!part.value || !total) continue;
    const share = (part.value / total) * 100;
    root.append(
      svg("circle", {
        cx: 70,
        cy: 70,
        r: 55,
        fill: "none",
        stroke: part.color,
        "stroke-width": 17,
        pathLength: 100,
        "stroke-dasharray": `${share} ${100 - share}`,
        "stroke-dashoffset": -offset,
        transform: "rotate(-90 70 70)",
      }),
    );
    offset += share;
  }
  root.append(
    svg("text", { x: 70, y: 72, "text-anchor": "middle", class: "donut-value" }, String(center)),
    svg("text", { x: 70, y: 91, "text-anchor": "middle", class: "donut-caption" }, caption),
  );
  const wrap = node("div", "donut-wrap");
  const legend = node("div", "legend");
  for (const part of parts) {
    const row = node("div", "legend-row");
    const dot = node("span", "dot");
    dot.style.background = part.color;
    row.append(dot, node("span", "", part.name), node("strong", "", part.text));
    legend.append(row);
  }
  wrap.append(root, legend);
  return wrap;
}

function gauge(percent, text, caption, color) {
  const root = chart(260, 150, `${caption}: ${text}`, "gauge");
  const arc = "M20 130A110 110 0 0 1 240 130";
  root.append(
    svg("path", {
      d: arc,
      fill: "none",
      class: "chart-track",
      "stroke-width": 22,
      "stroke-linecap": "round",
    }),
  );
  if (percent > 0)
    root.append(
      svg("path", {
        d: arc,
        fill: "none",
        stroke: color,
        "stroke-width": 22,
        "stroke-linecap": "round",
        pathLength: 100,
        "stroke-dasharray": `${Math.min(100, percent)} 200`,
      }),
    );
  root.append(
    svg("text", { x: 130, y: 108, "text-anchor": "middle", class: "gauge-value" }, text),
    svg("text", { x: 130, y: 136, "text-anchor": "middle", class: "gauge-caption" }, caption),
  );
  return root;
}

function barRow(name, percent, value, color, small) {
  const row = node("div", "bar-row");
  const label = node("span", "bar-name", name);
  if (small) label.append(node("small", "", small));
  const track = node("div", "bar-track");
  const fill = node("span");
  fill.style.width = `${Math.max(0, Math.min(100, percent))}%`;
  fill.style.background = color;
  track.append(fill);
  row.append(label, track, node("strong", "bar-value", value));
  return row;
}

function empty(text) {
  return node("p", "empty-row", text);
}

/* ---------- dashboard ---------- */

function hasDashboardSummary(item) {
  const fields = [
    "id",
    "score",
    "band",
    "verdict",
    "status",
    "confidence",
    "confidenceLabel",
    "sourceCount",
    "dataMode",
    "createdAt",
    "missing",
  ];
  return Boolean(
    item &&
      item.ioc &&
      item.ioc.value &&
      item.ioc.normalised &&
      item.ioc.type &&
      fields.every((field) => Object.prototype.hasOwnProperty.call(item, field)) &&
      item.breakdown &&
      Array.isArray(item.breakdown.signals) &&
      Array.isArray(item.missing) &&
      Array.isArray(item.providers) &&
      item.providers.every((provider) => provider.key && provider.status) &&
      Array.isArray(item.attackMappings) &&
      item.attackMappings.every((mapping) => mapping.techniqueId && mapping.name),
  );
}

async function loadDashboard() {
  const run = ++state.dataRun;
  const session = state.session;
  const stale = () => run !== state.dataRun || session !== state.session;
  state.loading = true;
  showError(el("recent-error"));
  try {
    const data = await api("/api/investigations?limit=50");
    if (stale()) return;
    const items = data.items || [];
    state.records = items.map((item) => ({
      ...item,
      ...(state.details.get(item.id) || {}),
      ioc: item.ioc,
    }));
    renderRecent();
    // The list response already contains dashboard fields; fetch details only
    // for older or incomplete list responses, keeping the fallback for them.
    const queue = items.filter(
      (item) => !state.details.has(item.id) && !hasDashboardSummary(item),
    );
    if (queue.length) el("scope-note").textContent = "Loading your lookups…";
    let failed = 0;
    let stop = false;
    const worker = async () => {
      while (queue.length && !stop && !stale()) {
        const item = queue.shift();
        try {
          const detail = await api(`/api/investigations/${encodeURIComponent(item.id)}`);
          if (session === state.session) state.details.set(item.id, detail);
        } catch (error) {
          failed += 1;
          if (error.status === 429 || error.status === 401) stop = true;
        }
      }
    };
    await Promise.all([worker(), worker(), worker(), worker()]);
    if (stale()) return;
    state.records = items.map((item) => ({
      ...item,
      ...(state.details.get(item.id) || {}),
      ioc: item.ioc,
    }));
    state.loading = false;
    renderDashboard(failed + queue.length);
    renderIndicatorHistory();
  } catch (error) {
    if (stale()) return;
    state.loading = false;
    el("scope-note").textContent = "Could not load your lookups.";
    el("recent-list").replaceChildren(node("div", "empty-row", error.message));
  }
}

function inRange(offset = 0) {
  const start = new Date();
  start.setHours(0, 0, 0, 0);
  const from = start.getTime() - (state.days - 1) * DAY - offset * state.days * DAY;
  const to = offset ? from + state.days * DAY : Infinity;
  return state.records.filter((r) => {
    const time = new Date(r.createdAt).getTime();
    return time >= from && time < to;
  });
}

// Splits the selected range into at most 60 equal time buckets.
function buckets(records) {
  const size = Math.ceil(state.days / 60);
  const count = Math.ceil(state.days / size);
  const start = new Date();
  start.setHours(0, 0, 0, 0);
  const first = start.getTime() - (state.days - 1) * DAY;
  const list = Array.from({ length: count }, (_, i) => ({
    start: first + i * size * DAY,
    items: [],
  }));
  for (const record of records) {
    const i = Math.floor((new Date(record.createdAt).getTime() - first) / (size * DAY));
    if (list[i]) list[i].items.push(record);
    else if (i >= count) list[count - 1].items.push(record);
  }
  return list;
}

function averageConfidence(records) {
  const known = records.filter(
    (r) => typeof r.confidence === "number" && r.confidenceLabel !== "UNKNOWN",
  );
  if (!known.length) return null;
  return Math.round((known.reduce((sum, r) => sum + r.confidence, 0) / known.length) * 100);
}

const answered = (provider) => String(provider.status).startsWith("OK");
const providerResults = (records) =>
  records
    .flatMap((r) => r.providers || [])
    .filter((p) => !["NOT_CONFIGURED", "NOT_APPLICABLE", "UNSUPPORTED"].includes(p.status));

function renderDashboard(missingCount = 0) {
  if (state.loading) return;
  const records = inRange();
  const demo = records.filter((r) => r.dataMode === "DEMO").length;
  const notes = [
    `Based on your latest ${plural(state.records.length, "saved lookup")} (up to 50). ${records.length} in this range.`,
  ];
  if (demo) notes.push(`${demo} are synthetic DEMO results.`);
  if (missingCount) notes.push(`${missingCount} could not be loaded, so charts may be incomplete.`);
  el("scope-note").textContent = notes.join(" ");
  renderSummary(records);
  renderTotal(records);
  renderStats(records);
  renderDiverging();
  renderInsight(records);
  renderBreakdowns(records);
  renderActivity(records);
  renderRecent();
}

const filters = {
  high: { title: "High risk", test: isHigh },
  suspicious: { title: "Suspicious", test: isSuspicious },
  partial: { title: "Partial data", test: isPartial },
  clean: { title: "Clean", test: isClean },
};

function summaryCard(tone, title, big, body, action, onClick) {
  const card = node("section", `alert-card ${tone}`);
  card.append(node("div", "alert-title", title));
  const content = node("div", "alert-body");
  content.append(
    node("strong", "", big),
    node("p", "", body),
    button(action, "ghost-button", onClick),
  );
  card.append(content);
  return card;
}

function renderSummary(records) {
  const rows = [
    ["high", "red", "Scored high risk in this range.", "Review"],
    ["suspicious", "amber", "Need a closer look.", "Open cases"],
    ["partial", "violet", "A provider did not answer.", "Check coverage"],
    ["clean", "green", "Complete lookups with low risk.", "View list"],
  ];
  el("summary-cards").replaceChildren(
    ...rows.map(([key, tone, body, action]) =>
      summaryCard(
        tone,
        filters[key].title.toUpperCase(),
        plural(records.filter(filters[key].test).length, "lookup"),
        body,
        action,
        () => {
          state.filter = key;
          renderRecent();
          el("recent-title").scrollIntoView({ block: "start" });
        },
      ),
    ),
  );
}

function renderTotal(records) {
  const target = el("total-card");
  target.replaceChildren(
    node("div", "label", "INVESTIGATIONS IN RANGE"),
    node("div", "big-number", records.length),
  );
  const types = node("div", "type-line");
  for (const [type, count] of countBy(records, (r) => r.ioc.type))
    types.append(node("span", "", `${type} · ${Math.round((count / records.length) * 100)}%`));
  const list = buckets(records);
  const bars = list.map((bucket) => ({
    value: bucket.items.length,
    color: bucket.items.some(isHigh) ? COLORS.orange : COLORS.ink,
    title: `${new Date(bucket.start).toLocaleDateString()}: ${plural(bucket.items.length, "lookup")}`,
  }));
  const axis = node("div", "axis");
  axis.append(
    node("span", "", new Date(list[0].start).toLocaleDateString()),
    node("span", "", "orange = includes high risk"),
    node("span", "", "today"),
  );
  target.append(types, thinBars(bars, "Lookups over time"), axis);
}

function renderStats(records) {
  const previous = inRange(1);
  // Compare periods only when the loaded records reach back far enough.
  const cutoff = Date.now() - 2 * state.days * DAY;
  const comparable =
    state.records.length < 50 ||
    state.records.some((r) => new Date(r.createdAt).getTime() < cutoff);
  const list = buckets(records);
  const stats = [
    ["Lookups", records.length, previous.length, (r) => r.length, COLORS.blue],
    [
      "High risk",
      records.filter(isHigh).length,
      previous.filter(isHigh).length,
      (r) => r.filter(isHigh).length,
      COLORS.red,
    ],
    [
      "Avg confidence",
      averageConfidence(records),
      averageConfidence(previous),
      (r) => averageConfidence(r) || 0,
      COLORS.green,
    ],
    [
      "Partial results",
      records.filter(isPartial).length,
      previous.filter(isPartial).length,
      (r) => r.filter(isPartial).length,
      COLORS.orange,
    ],
  ];
  el("stat-cards").replaceChildren(
    ...stats.map(([name, now, before, series, color]) => {
      const card = node("section", "card stat");
      const title = node("div", "stat-name");
      const mark = node("span", "stat-mark");
      mark.style.background = color;
      title.append(mark, node("span", "", name));
      const confidence = name === "Avg confidence";
      const line = node("div", "stat-line");
      line.append(node("strong", "", now === null ? "—" : confidence ? `${now}%` : now));
      if (comparable && previous.length && now !== null && before !== null) {
        const change = now - before;
        const chip = node(
          "span",
          "chip",
          `${change > 0 ? "↗ +" : change < 0 ? "↘ " : "→ "}${change}${confidence ? " pts" : ""}`,
        );
        chip.title = "Compared with the period before";
        line.append(chip);
      }
      card.append(
        title,
        line,
        areaChart(
          list.map((b) => series(b.items)),
          color,
          `${name} over time`,
        ),
      );
      return card;
    }),
  );
}

function renderDiverging() {
  const now = new Date();
  const months = Array.from({ length: 12 }, (_, i) => {
    const date = new Date(now.getFullYear(), now.getMonth() - 11 + i, 1);
    const items = state.records.filter((r) => {
      const d = new Date(r.createdAt);
      return d.getFullYear() === date.getFullYear() && d.getMonth() === date.getMonth();
    });
    return {
      date,
      clean: items.filter(isClean).length,
      risky: items.filter((r) => isHigh(r) || isSuspicious(r)).length,
    };
  });
  const top = Math.max(1, ...months.flatMap((m) => [m.clean, m.risky]));
  const root = chart(700, 264, "Clean lookups above and risky lookups below, by month");
  const readout = node("p", "readout");
  const describe = (m) =>
    `${m.date.toLocaleDateString(undefined, { month: "long", year: "numeric" })} · ${m.clean} clean · ${m.risky} risky`;
  readout.textContent = describe(months[11]);
  months.forEach((month, i) => {
    const x = i * 58 + 6;
    const current = i === 11;
    const up = month.clean ? Math.max(8, (month.clean / top) * 108) : 3;
    const down = month.risky ? Math.max(8, (month.risky / top) * 108) : 3;
    const group = svg(
      "g",
      { tabindex: 0, class: "month", "aria-label": describe(month) },
      svg("rect", { x, y: 0, width: 50, height: 240, fill: "transparent" }),
      svg("rect", {
        x,
        y: 118 - up,
        width: 46,
        height: up,
        rx: Math.min(9, up / 2),
        fill: current ? COLORS.blue : "#b4c2f5",
        class: "grow",
      }),
      svg("rect", {
        x,
        y: 124,
        width: 46,
        height: down,
        rx: Math.min(9, down / 2),
        fill: current ? COLORS.orange : "#f6cdb9",
      }),
      svg(
        "text",
        { x: x + 23, y: 258, "text-anchor": "middle", class: "axis-text" },
        month.date.toLocaleDateString(undefined, { month: "short" }),
      ),
    );
    for (const type of ["pointerenter", "focus", "click"])
      group.addEventListener(type, () => (readout.textContent = describe(month)));
    root.append(group);
  });
  el("diverge-chart").replaceChildren(readout, root);
}

function renderInsight(records) {
  const full = records.filter(
    (r) => (r.providers || []).length && providerResults([r]).every(answered),
  );
  const known = records.filter((r) => (r.providers || []).length);
  const percent = known.length ? `${Math.round((full.length / known.length) * 100)}%` : "—";
  el("insight-card").replaceChildren(
    node("h2", "", "Coverage insight"),
    node("div", "serif-number", percent),
    areaChart(
      buckets(records).map((b) => b.items.length),
      "#ffffff",
      "Lookup activity",
      240,
      70,
    ),
    node(
      "p",
      "",
      known.length
        ? "of lookups in this range had every configured provider answer. Check partial ones before trusting them."
        : "Run a lookup to see how often every provider answers.",
    ),
  );
}

function countBy(list, key) {
  const map = new Map();
  for (const item of list) {
    const k = key(item);
    if (k) map.set(k, (map.get(k) || 0) + 1);
  }
  return [...map.entries()].sort((a, b) => b[1] - a[1]);
}

function renderBreakdowns(records) {
  const palette = [COLORS.blue, COLORS.orange, COLORS.sky, COLORS.grey, COLORS.amber];
  const types = countBy(records, (r) => r.ioc.type).map(([name, value], i) => ({
    name,
    value,
    color: palette[i % palette.length],
    text: `${Math.round((value / records.length) * 100)}%`,
  }));
  el("type-chart").replaceChildren(
    records.length ? donut(types, records.length, "lookups") : empty("No lookups in this range."),
  );

  const results = providerResults(records);
  const rate = results.length
    ? Math.round((results.filter(answered).length / results.length) * 100)
    : null;
  const per = countBy(results, (p) => p.key).map(([key, total]) => {
    const ok = results.filter((p) => p.key === key && answered(p)).length;
    return `${providerNames[key] || key} ${Math.round((ok / total) * 100)}%`;
  });
  el("response-chart").replaceChildren(
    gauge(rate || 0, rate === null ? "—" : `${rate}%`, "answered", COLORS.green),
    node("p", "center-note", per.join(" · ") || "No provider results yet."),
  );

  const high = records.filter(isHigh).length;
  const flagged = high + records.filter(isSuspicious).length;
  const total = records.length;
  const size = (count) => (total && count ? Math.max(4, (count / total) * 130) : 0);
  const funnel = chart(300, 150, `${total} checked, ${flagged} flagged, ${high} high risk`);
  const [a, b, c] = [total ? 130 : 0, size(flagged), size(high)];
  [
    [1, 0.22],
    [0.7, 0.45],
    [0.4, 1],
  ].forEach(([k, opacity]) => {
    const [x, y, z] = [a * k, b * k, c * k].map((v) => v / 2);
    funnel.append(
      svg("path", {
        fill: COLORS.orange,
        opacity,
        d: `M0 ${75 - x}C70 ${75 - x} 80 ${75 - y} 150 ${75 - y}S230 ${75 - z} 300 ${75 - z}V${75 + z}C230 ${75 + z} 220 ${75 + y} 150 ${75 + y}S70 ${75 + x} 0 ${75 + x}Z`,
      }),
    );
  });
  const axis = node("div", "axis");
  axis.append(
    node("span", "", `${total} checked`),
    node("span", "", `${flagged} flagged`),
    node("span", "", `${high} high`),
  );
  el("flow-chart").replaceChildren(total ? funnel : empty("No lookups in this range."), axis);

  const bars = countBy(results.filter(answered), (p) => p.key).map(([key, n]) => [
    `${providerNames[key] || key} answered`,
    n,
  ]);
  bars.push(["Timeouts", results.filter((p) => p.status === "TIMEOUT").length]);
  bars.push(["Rate limited", results.filter((p) => p.status === "RATE_LIMITED").length]);
  bars.push(["Provider errors", results.filter((p) => p.status === "PROVIDER_ERROR").length]);
  const most = Math.max(1, ...bars.map((row) => row[1]));
  el("provider-chart").replaceChildren(
    ...(results.length
      ? bars.map(([name, n]) => barRow(name, (n / most) * 100, n, COLORS.blue))
      : [empty("No provider results yet.")]),
  );

  const techniques = countBy(
    records.flatMap((r) => r.attackMappings || []),
    (m) => `${m.techniqueId} ${m.name}`,
  ).slice(0, 6);
  const map = node("div", "treemap");
  techniques.forEach(([name, count], i) => {
    const tile = node("div", `tile t${i}`, name);
    tile.append(node("small", "", `${count}×`));
    tile.style.flexGrow = String(count);
    map.append(tile);
  });
  el("context-chart").replaceChildren(
    techniques.length ? map : empty("No provider-asserted technique in this range."),
  );
}

const dayKey = (date) => `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`;

function renderActivity(records) {
  const hours = Array(24).fill(0);
  for (const r of records) hours[new Date(r.createdAt).getHours()] += 1;
  const peak = hours.indexOf(Math.max(...hours));
  const head = node(
    "div",
    "big-small",
    records.length ? `${peak % 12 || 12} ${peak < 12 ? "am" : "pm"}` : "—",
  );
  const axis = node("div", "axis");
  for (const text of ["12a", "6a", "12p", "6p", "11p"]) axis.append(node("span", "", text));
  el("rhythm-chart").replaceChildren(
    head,
    node("p", "center-note left", "peak hour"),
    areaChart(hours, COLORS.blue, "Lookups by hour of day", 420, 130),
    axis,
  );

  const perDay = new Map(countBy(state.records, (r) => dayKey(new Date(r.createdAt))));
  const today = new Date();
  today.setHours(12, 0, 0, 0);
  const weekday = (today.getDay() + 6) % 7;
  const first = new Date(today);
  first.setDate(first.getDate() - weekday - 29 * 7);
  const heat = chart(630, 147, "Lookups per day for the last 30 weeks", "chart heat");
  const shades = ["#c3e8d4", "#8fd6b0", "#55bd88", "#2f9e6e"];
  const best = Math.max(1, ...perDay.values());
  for (let i = 0; i < 29 * 7 + weekday + 1; i += 1) {
    const date = new Date(first);
    date.setDate(date.getDate() + i);
    const count = perDay.get(dayKey(date)) || 0;
    const cell = svg("rect", {
      x: Math.floor(i / 7) * 21,
      y: (i % 7) * 21,
      width: 17,
      height: 17,
      rx: 4,
      ...(count
        ? { fill: shades[Math.max(0, Math.ceil((count / best) * 4) - 1)] }
        : { class: "heat-empty" }),
    });
    cell.append(svg("title", {}, `${date.toLocaleDateString()}: ${plural(count, "lookup")}`));
    heat.append(cell);
  }
  const scroll = node("div", "scroll-x");
  scroll.append(heat);
  el("streak-chart").replaceChildren(scroll);
  scroll.scrollLeft = scroll.scrollWidth;

  const days = [...perDay.keys()]
    .map((key) => {
      const [y, m, d] = key.split("-").map(Number);
      return Date.UTC(y, m, d) / DAY;
    })
    .sort((a, b) => a - b);
  let longest = 0;
  let run = 0;
  days.forEach((day, i) => {
    run = i && day - days[i - 1] === 1 ? run + 1 : 1;
    longest = Math.max(longest, run);
  });
  const cursor = new Date(today);
  if (!perDay.has(dayKey(cursor))) cursor.setDate(cursor.getDate() - 1);
  let current = 0;
  while (perDay.has(dayKey(cursor))) {
    current += 1;
    cursor.setDate(cursor.getDate() - 1);
  }
  const facts = [
    [current, "day streak right now", COLORS.orange],
    [longest, "longest streak, in days", COLORS.amber],
    [perDay.size ? best : 0, "lookups on your best day", "#5cb0c9"],
  ];
  el("streak-stats").replaceChildren(
    ...facts.map(([value, text, color]) => {
      const row = node("div", "fact");
      const square = node("span", "fact-mark");
      square.style.background = color;
      const words = node("div");
      words.append(node("strong", "", value), node("p", "", text));
      row.append(square, words);
      return row;
    }),
  );
}

function renderRecent() {
  const filter = filters[state.filter];
  const items = filter ? inRange().filter(filter.test) : state.records.slice(0, 5);
  el("recent-title").textContent = filter
    ? `${filter.title} in this range`
    : "Recent investigations";
  el("clear-filter").classList.toggle("hidden", !filter);
  renderHistoryRows(
    el("recent-list"),
    items,
    filter ? "Nothing in this group for the selected range." : undefined,
  );
}

/* ---------- result ---------- */

function clearResult() {
  state.current = null;
  state.openRun += 1;
  el("result-container").replaceChildren();
  el("result-section").classList.add("hidden");
  el("result-empty").classList.remove("hidden");
  if (state.currentView === "result") showView("result");
}

function resultCard(title, hint, id) {
  const card = node("section", "card");
  if (id) card.id = id;
  const head = node("div", "card-head");
  head.append(node("h2", "", title), node("span", "hint", hint || ""));
  card.append(head);
  return card;
}

function renderInvestigation(data) {
  state.current = data;
  if (data.id) state.details.set(data.id, data);
  const container = el("result-container");
  container.replaceChildren();
  el("result-empty").classList.add("hidden");
  el("result-section").classList.remove("hidden");
  showView("result");

  const breakdown = data.breakdown || {};
  const signals = Array.isArray(breakdown.signals) ? breakdown.signals : [];
  const providers = data.providers || [];
  const score = typeof data.score === "number" ? data.score : null;
  const partial = isPartial(data);
  const bandName = data.verdict === "UNKNOWN" ? "UNKNOWN" : pretty(data.band);
  const color = data.verdict === "UNKNOWN" ? COLORS.blue : bandColor(data.band);
  const confidenceKnown = data.confidenceLabel !== "UNKNOWN";
  const percent = Math.round((data.confidence || 0) * 100);
  const confidenceText = confidenceKnown ? `${data.confidenceLabel} · ${percent}%` : "Unavailable";

  const tags = node("div", "tags");
  tags.append(
    node("span", `status-tag ${data.dataMode === "DEMO" ? "demo" : ""}`, data.dataMode),
    node("span", `status-tag ${statusClass(data.status)}`, data.status),
  );
  container.append(tags);

  const jump = (id) => () => el(id).scrollIntoView({ block: "center" });
  const tone = isHigh(data)
    ? "red"
    : isSuspicious(data) || partial
      ? "amber"
      : isClean(data)
        ? "green"
        : "violet";
  const cards = node("div", "grid four");
  cards.append(
    summaryCard(
      tone,
      "VERDICT",
      `${bandName}${score === null ? "" : ` · ${score}`}`,
      partial
        ? "Partial data. Some sources are missing, so do not treat this as final."
        : data.qualifier || "Risk and confidence are separate.",
      "See why",
      jump("contribution-card"),
    ),
    summaryCard(
      "amber",
      "CONFIDENCE",
      confidenceText,
      `${plural(data.sourceCount || 0, "source")} contributed.`,
      "How it works",
      jump("confidence-card"),
    ),
  );
  providers.forEach((p, i) => {
    const ok = answered(p);
    cards.append(
      summaryCard(
        ok ? (i % 2 ? "violet" : "green") : "red",
        (providerNames[p.key] || p.key).toUpperCase(),
        p.status === "OK_WITH_DATA" ? "Returned data" : pretty(p.status),
        ok ? "This provider answered." : "No answer to score from this provider.",
        "Details",
        jump("coverage-card"),
      ),
    );
  });
  container.append(cards);

  const top = node("div", "grid split");
  const risk = resultCard("Risk score", "out of 100");
  const band = node("div", "result-band", bandName);
  band.style.color = color;
  risk.append(gauge(score || 0, score === null ? "—" : String(score), "risk score", color), band);
  const contribution = resultCard(
    "Score contribution",
    "signal · weight · points",
    "contribution-card",
  );
  if (!signals.length) contribution.append(empty("No scoreable signals were returned."));
  for (const signal of signals)
    contribution.append(
      barRow(
        signal.label || signal.key,
        signal.value * 100,
        `+${signal.contribution}`,
        COLORS.orange,
        `${providerNames[signal.provider] || signal.provider} · ${Math.round(signal.value * 100)}% signal · ${Math.round(signal.weight * 100)}% weight`,
      ),
    );
  top.append(risk, contribution);
  container.append(top);

  const history = resultCard("Past scores for this indicator", "from your latest 50 lookups");
  const historyBody = node("div");
  historyBody.id = "indicator-history";
  history.append(historyBody);
  container.append(history);

  const middle = node("div", "grid three");
  const weights = resultCard("Weight split", "by signal");
  const palette = [COLORS.blue, COLORS.orange, COLORS.sky, COLORS.amber, COLORS.grey];
  weights.append(
    signals.length
      ? donut(
          signals.map((s, i) => ({
            name: providerNames[s.provider] || s.provider,
            value: s.weight,
            color: palette[i % palette.length],
            text: `${Math.round(s.weight * 100)}%`,
          })),
          signals.length,
          signals.length === 1 ? "signal" : "signals",
        )
      : empty("Nothing to split yet."),
  );
  const confidence = resultCard("Evidence confidence", "", "confidence-card");
  confidence.append(
    gauge(
      confidenceKnown ? percent : 0,
      confidenceKnown ? `${percent}%` : "—",
      confidenceKnown ? String(data.confidenceLabel).toLowerCase() : "unavailable",
      COLORS.amber,
    ),
    node(
      "p",
      "center-note",
      breakdown.breadthNote ||
        `${plural(data.sourceCount || 0, "source")} contributed. Confidence cannot exceed MEDIUM with fewer than three sources.`,
    ),
  );
  const meaning = node("section", "card gradient");
  meaning.append(
    node("h2", "", "What this means"),
    node("div", "serif-number", score === null ? "—" : `${score} / 100`),
    node(
      "p",
      "",
      partial
        ? "This lookup is incomplete. A missing source does not count as zero, so check again before relying on it."
        : "Risk says how worrying the signals are. Confidence says how much evidence backs that up. Read both together.",
    ),
  );
  middle.append(weights, confidence, meaning);
  container.append(middle);

  const lower = node("div", "grid two");
  const coverage = resultCard("Provider coverage", "", "coverage-card");
  for (const provider of providers) {
    const row = node("div", "provider-chip");
    const statusText =
      provider.status === "OK_WITH_DATA"
        ? "Returned data"
        : provider.status === "OK_NO_DATA"
          ? "No matching record"
          : pretty(provider.status);
    const latencyText =
      typeof provider.latencyMs === "number" && Number.isFinite(provider.latencyMs)
        ? `${provider.latencyMs} ms`
        : "Latency unavailable";
    const sourceMode = provider.sourceMode || data.dataMode || "UNKNOWN";
    row.append(
      node("span", "", providerNames[provider.key] || provider.key),
      node("small", "", `${statusText} · ${latencyText} · ${sourceMode}`),
    );
    coverage.append(row);
  }
  const missing = Array.isArray(data.missing) ? data.missing : [];
  const missingPanel = node("section", "missing-panel");
  missingPanel.append(node("h3", "", "Missing evidence"));
  missingPanel.append(
    node(
      "p",
      "center-note left",
      missing.length
        ? `Missing score signals: ${missing.join(", ")}. Missing data does not count as zero.`
        : "No score signals are missing for this lookup.",
    ),
  );
  coverage.append(missingPanel);
  const attack = resultCard(
    "MITRE ATT&CK context",
    "Provider-asserted · not independently verified",
  );
  if (Array.isArray(data.attackMappings) && data.attackMappings.length) {
    for (const mapping of data.attackMappings) {
      const item = node("div", "attack-item");
      const name = node("span", "attack-name", mapping.name);
      const details = [
        ...(Array.isArray(mapping.tactics) ? mapping.tactics : []),
        mapping.sourceRef ? `OTX pulse ${mapping.sourceRef}` : null,
        mapping.confidence ? `Confidence ${mapping.confidence}` : null,
      ].filter(Boolean);
      name.append(
        node(
          "small",
          "",
          `${mapping.source} · ${mapping.assertedAt ? new Date(mapping.assertedAt).toLocaleDateString() : "asserted by provider"}${details.length ? ` · ${details.join(" · ")}` : ""}`,
        ),
      );
      if (typeof mapping.url === "string" && mapping.url.startsWith("https://attack.mitre.org/")) {
        const link = node("a", "attack-reference", "MITRE reference");
        link.href = mapping.url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        name.append(link);
      }
      item.append(node("span", "attack-id", mapping.techniqueId), name);
      attack.append(item);
    }
  } else {
    attack.append(
      empty(
        data.dataMode === "DEMO"
          ? "No technique mapping in this fixture."
          : "No ATT&CK techniques were asserted by the available providers.",
      ),
    );
  }
  lower.append(coverage, attack);
  container.append(
    lower,
    node(
      "p",
      "disclaimer",
      data.dataMode === "DEMO"
        ? "Synthetic DEMO fixture — not live intelligence. Do not use this result for operational decisions."
        : "Provider-asserted intelligence is not independently verified. No conclusion should be based on missing data alone.",
    ),
  );
  renderIndicatorHistory();
  window.scrollTo({ top: 0 });
}

function renderIndicatorHistory() {
  const target = el("indicator-history");
  const data = state.current;
  if (!target || !data) return;
  const key = iocKey(data);
  const matches = state.records
    .filter((r) => iocKey(r) === key && r.dataMode === data.dataMode && typeof r.score === "number")
    .sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt));
  if (!matches.length) {
    target.replaceChildren(
      empty(
        state.loading ? "Loading earlier lookups…" : "No scored lookups saved for this indicator.",
      ),
    );
    return;
  }
  const latest = matches[matches.length - 1];
  const axis = node("div", "axis");
  axis.append(
    node("span", "", new Date(matches[0].createdAt).toLocaleDateString()),
    node("span", "", plural(matches.length, "scored lookup")),
    node("span", "", new Date(latest.createdAt).toLocaleDateString()),
  );
  target.replaceChildren(
    node("div", "big-small", `${latest.score} latest`),
    thinBars(
      matches.map((r) => ({
        value: r.score,
        color: bandColor(r.band),
        title: `${new Date(r.createdAt).toLocaleString()}: ${r.score}`,
      })),
      "Past risk scores",
      24,
    ),
    axis,
  );
}

/* ---------- history ---------- */

function renderHistoryRows(container, items, emptyText) {
  container.replaceChildren();
  if (!items.length) {
    container.append(
      node(
        "div",
        "empty-row",
        emptyText || "No investigations yet. Your saved results will appear here.",
      ),
    );
    return;
  }
  for (const item of items) {
    const row = node("div", "history-row");
    row.append(node("div", "history-ioc", item.ioc.normalised));
    row.append(node("div", "history-type", item.ioc.type));
    row.append(
      node(
        "span",
        `status-tag ${statusClass(item.dataMode === "DEMO" ? "DEMO" : item.status)}`,
        item.dataMode === "DEMO" ? "DEMO" : item.status,
      ),
    );
    row.append(node("div", "history-date", new Date(item.createdAt).toLocaleDateString()));
    const actions = node("div", "history-actions");
    actions.append(
      button("Open", "row-action", () => void openInvestigation(item.id)),
      button("Delete", "row-action danger", () => void removeInvestigation(item.id)),
    );
    row.append(actions);
    container.append(row);
  }
}

const listError = () => el(state.currentView === "history" ? "history-error" : "recent-error");

async function openInvestigation(id) {
  const run = ++state.openRun;
  const session = state.session;
  try {
    const result = await api(`/api/investigations/${encodeURIComponent(id)}`);
    if (run !== state.openRun || session !== state.session) return;
    renderInvestigation(result);
    if (!state.records.length) void loadDashboard();
  } catch (error) {
    if (session === state.session) showError(listError(), error.message);
  }
}

async function removeInvestigation(id) {
  if (
    !window.confirm(
      "Delete this investigation? The shared provider cache will remain until its expiry.",
    )
  )
    return;
  try {
    await api(`/api/investigations/${encodeURIComponent(id)}`, { method: "DELETE" });
    state.details.delete(id);
    state.records = state.records.filter((r) => r.id !== id);
    if (state.current && state.current.id === id) clearResult();
    await Promise.all([loadDashboard(), loadHistory(state.historyQuery)]);
  } catch (error) {
    showError(listError(), error.message);
  }
}

async function loadHistory(query = "") {
  state.historyQuery = query;
  const run = ++state.historyRun;
  const session = state.session;
  showError(el("history-error"));
  const params = new URLSearchParams({ limit: "50" });
  if (query) params.set("q", query);
  try {
    const data = await api(`/api/investigations?${params.toString()}`);
    if (run !== state.historyRun || session !== state.session) return;
    el("history-count").textContent = `${plural(data.items.length, "record")} · latest 50`;
    renderHistoryRows(
      el("history-list"),
      data.items,
      query ? "No investigations match that filter." : undefined,
    );
  } catch (error) {
    if (run !== state.historyRun || session !== state.session) return;
    el("history-list").replaceChildren(node("div", "empty-row", "Could not load history."));
    showError(el("history-error"), error.message);
  }
}

/* ---------- start and events ---------- */

async function initialize() {
  try {
    const config = await api("/api/config");
    state.mode = config.dataMode;
    const pill = el("mode-pill");
    pill.classList.toggle("live", state.mode === "LIVE");
    pill.querySelector("span").textContent = `${state.mode} MODE`;
    if (state.mode === "LIVE") {
      el("source-summary").textContent = "Sources: configured providers";
      el("live-disclosure").classList.remove("hidden");
    }
    const session = await api("/api/auth/session");
    setAuthenticated(session.authenticated);
    if (session.authenticated) {
      el("passphrase").value = "";
      await loadDashboard();
    }
  } catch (error) {
    setAuthenticated(false);
    showError(el("login-error"), error.message);
  }
}

el("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  showError(el("login-error"));
  try {
    await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ passphrase: el("passphrase").value }),
    });
    el("passphrase").value = "";
    el("data-panel").classList.add("hidden");
    setAuthenticated(true);
    showView("investigate");
    await loadDashboard();
  } catch (error) {
    showError(el("login-error"), error.message);
  }
});

el("logout-button").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST" });
  } finally {
    el("data-panel").classList.add("hidden");
    resetWorkspace();
  }
});

el("investigation-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = el("investigate-button");
  const session = state.session;
  submit.disabled = true;
  submit.textContent = "Checking…";
  showError(el("investigation-error"));
  clearResult();
  const run = state.openRun;
  try {
    const result = await api("/api/investigations", {
      method: "POST",
      body: JSON.stringify({ ioc: el("ioc-input").value }),
    });
    if (session !== state.session) return;
    // Do not pull the user away if they opened something else while waiting.
    if (run === state.openRun) renderInvestigation(result);
    await loadDashboard();
  } catch (error) {
    if (session !== state.session) return;
    if (state.currentView !== "investigate") setView("investigate");
    showError(el("investigation-error"), error.message);
  } finally {
    submit.disabled = false;
    submit.textContent = "Investigate";
  }
});

el("range").addEventListener("click", (event) => {
  const chosen = event.target.closest("button[data-days]");
  if (!chosen) return;
  state.days = Number(chosen.dataset.days);
  for (const item of el("range").querySelectorAll("button")) {
    item.classList.toggle("active", item === chosen);
    item.setAttribute("aria-pressed", String(item === chosen));
  }
  renderDashboard();
});

el("clear-result").addEventListener("click", clearResult);
el("clear-filter").addEventListener("click", () => {
  state.filter = null;
  renderRecent();
});
el("nav-investigate").addEventListener("click", () => setView("investigate"));
el("nav-result").addEventListener("click", () => setView("result"));
el("nav-history").addEventListener("click", () => setView("history"));
el("view-all").addEventListener("click", () => setView("history"));
el("new-investigation").addEventListener("click", () => {
  setView("investigate");
  el("ioc-input").focus();
});
el("history-search-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void loadHistory(el("history-search").value.trim());
});
const handleThemeToggle = () =>
  applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark", true);
el("theme-toggle").addEventListener("click", handleThemeToggle);
el("theme-toggle-login").addEventListener("click", handleThemeToggle);

function toggleData() {
  const panel = el("data-panel");
  panel.classList.toggle("hidden");
  if (!panel.classList.contains("hidden")) panel.focus();
}
el("privacy-toggle").addEventListener("click", toggleData);
el("about-button").addEventListener("click", toggleData);
el("login-about").addEventListener("click", toggleData);
el("close-data").addEventListener("click", () => el("data-panel").classList.add("hidden"));
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") el("data-panel").classList.add("hidden");
});

void initialize();

/* ===== Liquid glass sliding bubble (append to the end of app.js) ===== */
(() => {
  const groups = [...document.querySelectorAll(".main-nav, .range")];
  for (const group of groups) {
    const thumb = document.createElement("span");
    thumb.className = "glass-thumb";
    thumb.setAttribute("aria-hidden", "true");
    group.classList.add("has-thumb");
    group.prepend(thumb);
    let last = null;
    const place = () => {
      const active = group.querySelector("button.active");
      // a hidden group has no size yet, so wait until it is shown
      if (!active || !group.offsetWidth) return;
      const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      thumb.style.left = `${active.offsetLeft}px`;
      thumb.style.width = `${active.offsetWidth}px`;
      if (last && last !== active && !reduce) {
        thumb.classList.remove("moving");
        void thumb.offsetWidth;
        thumb.classList.add("moving");
      }
      last = active;
      thumb.classList.add("ready");
    };
    // ignore the bubble's own class changes, or it would trigger itself forever
    new window.MutationObserver((records) => {
      if (records.some((r) => r.target !== thumb)) place();
    }).observe(group, { attributes: true, subtree: true, attributeFilter: ["class"] });
    new window.ResizeObserver(place).observe(group);
    window.addEventListener("resize", place);
    place();
  }
})();
