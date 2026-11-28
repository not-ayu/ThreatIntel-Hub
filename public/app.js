const el = (id) => document.getElementById(id);
const state = { mode: "DEMO", historyQuery: "", currentView: "investigate" };
const providerNames = { virustotal: "VirusTotal", otx: "AlienVault OTX", abuseipdb: "AbuseIPDB" };

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has("content-type")) headers.set("content-type", "application/json");
  const response = await fetch(path, { ...options, headers, credentials: "same-origin" });
  if (response.status === 204) return null;
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.message || `Request failed (${response.status}).`);
  return payload;
}

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined && text !== null) element.textContent = String(text);
  return element;
}

function showError(target, message = "") {
  target.textContent = message;
}

function statusClass(status) {
  if (
    status === "PARTIAL" ||
    status === "NOT_CONFIGURED" ||
    status === "RATE_LIMITED" ||
    status === "TIMEOUT"
  )
    return "partial";
  if (status === "FAILED" || status === "PROVIDER_ERROR") return "failed";
  if (status === "DEMO") return "demo";
  return "";
}

function setAuthenticated(authed) {
  el("login-gate").classList.toggle("hidden", authed);
  el("workspace-view").classList.toggle("hidden", !authed);
  document.querySelector(".sidebar").classList.toggle("hidden", !authed);
  document.querySelector(".topbar").classList.toggle("hidden", !authed);
}

function setView(view) {
  state.currentView = view;
  const isHistory = view === "history";
  el("investigate-view").classList.toggle("hidden", isHistory);
  el("history-view").classList.toggle("hidden", !isHistory);
  el("page-title").textContent = isHistory ? "Investigation history" : "Investigate";
  el("nav-investigate").classList.toggle("active", !isHistory);
  el("nav-history").classList.toggle("active", isHistory);
  if (isHistory) void loadHistory(state.historyQuery);
  else void loadRecent();
}

function bandColor(band) {
  if (band === "CLEAN" || band === "LOW_RISK") return "var(--green)";
  if (band === "SUSPICIOUS") return "var(--amber)";
  if (band === "HIGH_RISK" || band === "CRITICAL") return "var(--red)";
  return "var(--blue)";
}

function renderInvestigation(data) {
  const resultSection = el("result-section");
  const container = el("result-container");
  container.replaceChildren();
  resultSection.classList.remove("hidden");
  const card = node("article", "result-card");

  const header = node("div", "result-header");
  const identity = node("div");
  identity.append(node("div", "result-ioc", data.ioc.value));
  identity.append(
    node("div", "result-meta", `${data.ioc.type} · ${new Date(data.createdAt).toLocaleString()}`),
  );
  const tags = node("div");
  const modeTag = node(
    "span",
    `status-tag ${data.dataMode === "DEMO" ? "demo" : ""}`,
    data.dataMode,
  );
  const stateTag = node("span", `status-tag ${statusClass(data.status)}`, data.status);
  tags.append(modeTag, stateTag);
  header.append(identity, tags);
  card.append(header);

  const breakdown = data.breakdown || {};
  const signals = Array.isArray(breakdown.signals) ? breakdown.signals : [];
  const grid = node("div", "result-grid");
  const scoreBlock = node("div", "score-block");
  const scoreRing = node("div", "score-ring");
  const score = data.score;
  scoreRing.style.setProperty("--score", score === null ? "0" : String(score));
  scoreRing.style.setProperty("--ring-color", bandColor(data.band));
  const scoreRingContent = node("div", "score-ring-content");
  scoreRingContent.append(node("strong", "", score === null ? "—" : score));
  scoreRingContent.append(node("small", "", "RISK SCORE"));
  scoreRing.append(scoreRingContent);
  scoreBlock.append(scoreRing);
  const band = node(
    "div",
    "result-band",
    data.verdict === "UNKNOWN" ? "UNKNOWN" : (data.band || "UNKNOWN").replaceAll("_", " "),
  );
  band.style.color = bandColor(data.band);
  scoreBlock.append(band);
  scoreBlock.append(
    node("div", "result-score-caption", data.qualifier || "Risk and confidence are separate."),
  );
  const confidence = node("div", "confidence-box");
  confidence.append(node("div", "label", "EVIDENCE CONFIDENCE"));
  confidence.append(
    node(
      "strong",
      "",
      data.confidenceLabel === "UNKNOWN"
        ? "Unavailable"
        : `${data.confidenceLabel} · ${Math.round((data.confidence || 0) * 100)}%`,
    ),
  );
  confidence.append(
    node(
      "p",
      "",
      breakdown.breadthNote ||
        `${data.sourceCount} source${data.sourceCount === 1 ? "" : "s"} contributed. Confidence cannot exceed MEDIUM with fewer than three sources.`,
    ),
  );
  scoreBlock.append(confidence);

  const evidence = node("div", "evidence-block");
  evidence.append(node("h3", "", "Score contribution"));
  if (!signals.length)
    evidence.append(node("p", "missing-text", "No scoreable signals were returned."));
  for (const signal of signals) {
    const row = node("div", "signal-row");
    const name = node("div", "signal-name", signal.label || signal.key);
    name.append(node("small", "", providerNames[signal.provider] || signal.provider));
    const bar = node("div", "signal-bar");
    const fill = node("span");
    fill.style.width = `${Math.max(0, Math.min(100, signal.value * 100))}%`;
    bar.append(fill);
    row.append(
      name,
      bar,
      node("div", "signal-value", `${Math.round(signal.value * 100)}%`),
      node("div", "signal-weight", `${Math.round(signal.weight * 100)}% · +${signal.contribution}`),
    );
    evidence.append(row);
  }
  grid.append(scoreBlock, evidence);
  card.append(grid);

  const lower = node("div", "result-lower");
  const providerCell = node("div", "lower-cell");
  providerCell.append(node("h3", "", "Provider coverage"));
  for (const provider of data.providers || []) {
    const chip = node("div", "provider-chip");
    chip.append(node("span", "", providerNames[provider.key] || provider.key));
    const detail =
      provider.status === "OK_WITH_DATA" ? "Returned data" : provider.status.replaceAll("_", " ");
    chip.append(node("small", "", detail));
    providerCell.append(chip);
  }
  const missing = Array.isArray(data.missing) ? data.missing : [];
  if (missing.length)
    providerCell.append(
      node(
        "p",
        "missing-text",
        `Missing score signals: ${missing.join(", ")}. Missing data does not count as zero.`,
      ),
    );
  lower.append(providerCell);

  const attackCell = node("div", "lower-cell");
  attackCell.append(node("h3", "", "MITRE ATT&CK context"));
  if (Array.isArray(data.attackMappings) && data.attackMappings.length) {
    for (const mapping of data.attackMappings) {
      const item = node("div", "attack-item");
      item.append(node("span", "attack-id", mapping.techniqueId));
      const name = node("span", "attack-name", mapping.name);
      name.append(
        node(
          "small",
          "",
          `${mapping.source} · ${mapping.assertedAt ? new Date(mapping.assertedAt).toLocaleDateString() : "asserted by provider"}`,
        ),
      );
      item.append(name);
      attackCell.append(item);
    }
  } else {
    attackCell.append(
      node(
        "p",
        "attack-empty",
        data.dataMode === "DEMO"
          ? "No technique mapping in this fixture."
          : "No provider-asserted technique was returned.",
      ),
    );
  }
  lower.append(attackCell);
  card.append(lower);
  card.append(
    node(
      "div",
      "result-disclaimer",
      data.dataMode === "DEMO"
        ? "Synthetic DEMO fixture — not live intelligence. Do not use this result for operational decisions."
        : "Provider-asserted intelligence is not independently verified. No conclusion should be based on missing data alone.",
    ),
  );
  container.append(card);
  resultSection.scrollIntoView({ behavior: "smooth", block: "start" });
}

function renderHistoryRows(container, items) {
  container.replaceChildren();
  if (!items.length) {
    container.append(
      node("div", "empty-row", "No investigations yet. Your saved results will appear here."),
    );
    return;
  }
  for (const item of items) {
    const row = node("div", "history-row");
    row.append(node("div", "history-ioc", item.ioc.normalised));
    row.append(node("div", "history-type", item.ioc.type));
    const status = node(
      "span",
      `status-tag ${statusClass(item.dataMode === "DEMO" ? "DEMO" : item.status)}`,
      item.dataMode === "DEMO" ? "DEMO" : item.status,
    );
    row.append(status);
    row.append(node("div", "history-date", new Date(item.createdAt).toLocaleDateString()));
    const actions = node("div", "history-actions");
    const open = node("button", "row-action", "Open");
    open.type = "button";
    open.addEventListener("click", () => openInvestigation(item.id));
    const remove = node("button", "row-action danger", "Delete");
    remove.type = "button";
    remove.addEventListener("click", () => void removeInvestigation(item.id));
    actions.append(open, remove);
    row.append(actions);
    container.append(row);
  }
}

async function openInvestigation(id) {
  try {
    const result = await api(`/api/investigations/${encodeURIComponent(id)}`);
    setView("investigate");
    renderInvestigation(result);
  } catch (error) {
    showError(el("history-error"), error.message);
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
    await Promise.all([loadRecent(), loadHistory(state.historyQuery)]);
  } catch (error) {
    showError(el("history-error"), error.message);
  }
}

async function loadRecent() {
  try {
    const data = await api("/api/investigations?limit=5");
    renderHistoryRows(el("recent-list"), data.items);
  } catch (error) {
    el("recent-list").replaceChildren(node("div", "empty-row", error.message));
  }
}

async function loadHistory(query = "") {
  state.historyQuery = query;
  showError(el("history-error"));
  const params = new URLSearchParams({ limit: "50" });
  if (query) params.set("q", query);
  try {
    const data = await api(`/api/investigations?${params.toString()}`);
    el("history-count").textContent =
      `${data.items.length} record${data.items.length === 1 ? "" : "s"} · latest 50`;
    renderHistoryRows(el("history-list"), data.items);
  } catch (error) {
    el("history-list").replaceChildren(node("div", "empty-row", "Could not load history."));
    showError(el("history-error"), error.message);
  }
}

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
      await loadRecent();
      el("passphrase").value = "";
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
    setAuthenticated(true);
    await loadRecent();
  } catch (error) {
    showError(el("login-error"), error.message);
  }
});

el("logout-button").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST" });
  } finally {
    setAuthenticated(false);
  }
});

el("investigation-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = el("investigate-button");
  button.disabled = true;
  showError(el("investigation-error"));
  el("result-section").classList.add("hidden");
  try {
    const result = await api("/api/investigations", {
      method: "POST",
      body: JSON.stringify({ ioc: el("ioc-input").value }),
    });
    renderInvestigation(result);
    await loadRecent();
  } catch (error) {
    showError(el("investigation-error"), error.message);
  } finally {
    button.disabled = false;
  }
});

el("clear-result").addEventListener("click", () => {
  el("result-container").replaceChildren();
  el("result-section").classList.add("hidden");
});
el("nav-investigate").addEventListener("click", () => setView("investigate"));
el("nav-history").addEventListener("click", () => setView("history"));
el("view-all").addEventListener("click", () => setView("history"));
el("new-investigation").addEventListener("click", () => setView("investigate"));
el("history-search-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void loadHistory(el("history-search").value.trim());
});
const toggleData = () => el("data-panel").classList.toggle("hidden");
el("privacy-toggle").addEventListener("click", toggleData);
el("about-button").addEventListener("click", toggleData);
el("close-data").addEventListener("click", () => el("data-panel").classList.add("hidden"));

void initialize();
