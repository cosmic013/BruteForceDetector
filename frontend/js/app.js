/*
 * app.js - dashboard logic.
 *
 * RULE: this file never detects or blocks anything. It asks the C program
 * for data (GET /api/state once per second), shows it, and sends clicks and
 * form input to the C program (POST /api/...). Search and filter only choose
 * which of the C program's rows to show. Blocking happens in C: the login
 * page simply shows what the server answered.
 */
"use strict";

let state = null;            // last /api/state answer from C
let currentPage = "overview";
let settingsLoaded = false;  // fill the settings form once, not on every poll
let me = null;               // last /api/auth/me answer
let authMode = "login";
let lastAuthIp = "";         // IP the server used for the last login attempt
let blockedUntil = 0;        // Date.now() when the shown block ends (countdown only)
let dpMode = "normalized";

/* ---------------- helpers ---------------- */

const $ = (id) => document.getElementById(id);

// Text from the server (usernames typed by attackers!) is always escaped.
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
const fmt = (n) => Number(n || 0).toLocaleString("en-US");
const pct = (x) => (x === null || x === undefined ? "–" : (x * 100).toFixed(1) + "%");
const pct0 = (x) => (x === null || x === undefined ? "–" : Math.round(x * 100) + "%");
const shortTime = (t) => (t ? t.slice(11) : "");
const plural = (n, word) => `${fmt(n)} ${word}${n === 1 ? "" : "s"}`;

function duration(seconds) {
  if (seconds === null || seconds === undefined) return "–";
  seconds = Math.max(0, Math.round(seconds));
  if (seconds < 60) return seconds + " s";
  const m = Math.floor(seconds / 60), s = seconds % 60;
  if (m < 60) return m + " min" + (s ? " " + s + " s" : "");
  return Math.floor(m / 60) + " h " + (m % 60) + " min";
}

let toastTimer = null;
function toast(message, isError) {
  const el = $("toast");
  el.textContent = message;
  el.className = "toast show" + (isError ? " error" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.className = "toast"), 3400);
}

// Low-level call. Every POST carries "X-Requested-With: AuthShield": the
// server requires it for login/registration (protection against cross-site
// request forgery), and it is harmless elsewhere.
async function api(path, data, options = {}) {
  const init = { method: options.method || (data !== undefined || options.raw !== undefined ? "POST" : "GET"),
                 headers: { "X-Requested-With": "AuthShield" }, credentials: "same-origin", cache: "no-store" };
  if (options.raw !== undefined) {
    init.body = options.raw;
    init.headers["Content-Type"] = "text/plain";
  } else if (data) {
    init.body = new URLSearchParams(data).toString();
    init.headers["Content-Type"] = "application/x-www-form-urlencoded";
  }
  const response = await fetch(path, init);
  let json = null;
  try { json = await response.json(); } catch (e) { json = { ok: false, error: "Unreadable answer from the server" }; }
  return { status: response.status, json };
}

// Dashboard actions: toast the answer, then refresh.
async function post(path, data, rawBody) {
  try {
    const { status, json } = await api(path, data || {}, rawBody !== undefined ? { raw: rawBody } : {});
    if (status >= 400 || json.ok === false) toast(json.error || "Request failed", true);
    else if (json.message) toast(json.message);
    refresh();
    return json;
  } catch (err) {
    toast("Cannot reach detector.exe", true);
    return null;
  }
}

/* ---------------- navigation ---------------- */

function showPage(page) {
  if (!document.getElementById("page-" + page)) page = "overview";
  currentPage = page;
  document.querySelectorAll(".page").forEach((p) => (p.hidden = p.id !== "page-" + page));
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("active", a.dataset.page === page));
  if (page === "settings") settingsLoaded = false;   // refill with current values
  if (page === "login") loadMe();
  if (page === "intel" && !$("dp-result").innerHTML) runDp();
  render();
}
window.addEventListener("hashchange", () => showPage(location.hash.slice(1)));

/* ---------------- polling ---------------- */

async function refresh() {
  try {
    const response = await fetch("/api/state", { cache: "no-store" });
    state = await response.json();
    $("offline").hidden = true;
    render();
    if (currentPage === "login") refreshIpStatus();
  } catch (err) {
    $("offline").hidden = false;
    $("mode-pill").textContent = "Offline";
    $("mode-pill").className = "pill";
  }
}

function render() {
  if (!state) return;
  renderTopbar();
  const renderers = {
    overview: renderOverview, login: renderLogin, live: renderLive, intel: renderIntel, blocked: renderBlocked,
    simulator: renderSimulator, performance: renderPerformance, settings: renderSettings,
  };
  renderers[currentPage]();
}

/* ---------------- top bar ---------------- */

function renderTopbar() {
  const pill = $("mode-pill");
  const names = { running: "Running", paused: "Paused", finished: "Replay finished", idle: "Idle", live: "Live" };
  pill.textContent = names[state.mode] || state.mode;
  pill.className = "pill " + state.mode;
  $("dev-pill").hidden = !state.dev_mode;
  let source = esc(state.source);
  if (state.live) source = "Real logins on this server" + (state.sim_time ? `, ${esc(state.sim_time.slice(11))}` : "");
  else if (state.source.includes("sample_auth.log")) source += '<span class="tag">sample data</span>';
  else if (state.source.startsWith("Simulation")) source += '<span class="tag">simulated</span>';
  $("source-text").innerHTML = source;
  const p = state.progress;
  $("progress").hidden = state.live;
  $("replay-controls").hidden = state.live;
  $("progress-bar").style.width = p.total ? (100 * p.processed / p.total).toFixed(1) + "%" : "0";
  const speedSelect = $("speed-select");
  if (document.activeElement !== speedSelect) speedSelect.value = String(state.speed);
  const navBlocked = $("nav-blocked");
  navBlocked.textContent = state.counters.blocked_ips;
  navBlocked.classList.toggle("on", state.counters.blocked_ips > 0);
  const navLk = $("nav-lookalike");
  navLk.textContent = state.lookalike.names_flagged || "";
  navLk.classList.toggle("warn", state.lookalike.names_flagged > 0);
}

/* ---------------- shared pieces ---------------- */

function severityBadge(severity) {
  const label = severity.charAt(0).toUpperCase() + severity.slice(1);
  return `<span class="badge ${esc(severity)}">${esc(label)}</span>`;
}

function scoreCell(score, severity) {
  const ban = state.settings.score_threshold;
  const width = Math.min(100, (100 * score) / ban).toFixed(0);
  return `<div class="score"><b>${score.toFixed(1)}</b><div class="score-bar" title="${score.toFixed(1)} of ${ban} to block"><span class="${esc(severity)}" style="width:${width}%"></span></div></div>`;
}

// The three-window meter: one small bar per deque, filled to count/threshold.
function windowMeter(ip) {
  const s = state.settings;
  const parts = [[ip.short, s.short_threshold, "10 s"], [ip.medium, s.medium_threshold, "10 min"], [ip.long, s.long_threshold, "1 h"]];
  return '<div class="windows">' + parts.map(([count, threshold, name]) => {
    const ratio = Math.min(1, count / threshold);
    const level = ratio >= 1 ? "full" : ratio >= 0.6 ? "mid" : "";
    return `<div class="win" title="${name}: ${count} of ${threshold}"><div class="win-bar"><div class="win-fill ${level}" style="width:${(ratio * 100).toFixed(0)}%"></div></div><span class="win-text">${count}/${threshold}</span></div>`;
  }).join("") + "</div>";
}

const statusCell = (status) => (status === "SUCCESS" ? '<span class="ok">Success</span>' : '<span class="bad">Failed</span>');

function labelCell(event) {
  if (event.blocked) return '<span class="badge blocked">Blocked</span>';
  if (event.label === "Blocked now") return '<span class="badge critical">Blocked now</span>';
  if (event.label === "Normal" || event.label === "Failed login") return `<span class="dim">${esc(event.label)}</span>`;
  if (event.label.startsWith("Lookalike")) return `<span class="badge lk">${esc(event.label)}</span>`;
  return `<span class="badge cat">${esc(event.label)}</span>`;
}

function categoryText(cat) {
  if (!cat || cat === "None") return '<span class="dim">Not classified</span>';
  return cat.startsWith("Lookalike") ? `<span class="badge lk">${esc(cat)}</span>` : esc(cat);
}

function alertItems(alerts, max) {
  const shown = alerts.filter((a) => a.category !== "Unblocked").slice(0, max);
  if (!shown.length) return '<li class="empty">Nothing suspicious so far.</li>';
  return shown.map((a) => `
    <li class="${esc(a.severity)}">
      <div class="alert-top"><b>${esc(a.category)}${a.ip ? '<span class="mono">' + esc(a.ip) + "</span>" : ""}</b><span class="alert-time">${esc(shortTime(a.time))}</span></div>
      <div class="alert-msg">${esc(a.message)}</div>
    </li>`).join("");
}

/* ---------------- Overview ---------------- */

// setTexts({ id: text }): fills several elements at once.
function setTexts(texts) {
  for (const id in texts) $(id).textContent = texts[id];
}

function renderOverview() {
  const c = state.counters, s = state.settings;
  const bar = $("status-bar");
  const idle = state.mode === "idle";
  let title, sub;
  if (c.blocked_ips > 0) title = `Blocking ${plural(c.blocked_ips, "IP")}`;
  else if (c.suspicious_ips > 0) title = `Watching ${plural(c.suspicious_ips, "suspicious IP")}`;
  else title = idle ? "Ready" : "Protection active";
  if (state.live) sub = "Live: every login on this server goes through the detector.";
  else if (idle) sub = "Sign in on Live login, or start a simulation.";
  else sub = `Replaying ${state.source.replace(/^Simulation: /, "simulation: ").replace(/^CSV: /, "log file ")}`;
  bar.className = "status-bar" + (idle && !c.total_attempts ? " idle" : c.blocked_ips > 0 || c.suspicious_ips > 0 ? " alert" : "");
  $("status-title").textContent = title;
  $("status-sub").textContent = sub;
  $("status-facts").innerHTML = [
    ["Ban score", s.score_threshold], ["Ban length", duration(s.ban_duration)],
    ["Accounts", fmt(state.auth.users)], ["Signed in", fmt(state.auth.sessions)],
    ["Protected names", fmt(state.lookalike.protected.length)],
  ].map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("");

  setTexts({
    "k-total": fmt(c.total_attempts), "k-failed": fmt(c.failed), "k-susp": fmt(c.suspicious_ips), "k-blocked": fmt(c.blocked_ips),
    "k-total-sub": c.total_attempts ? `${fmt(c.success)} successful` : "",
    "k-failed-sub": c.blocked_events ? `${fmt(c.blocked_events)} refused while blocked` :
      c.total_attempts ? `${Math.round((100 * c.failed) / c.total_attempts)}% of all attempts` : "",
    "k-susp-sub": c.tracked_ips ? `of ${plural(c.tracked_ips, "IP")} seen` : "",
    "k-blocked-sub": c.total_bans ? `${plural(c.total_bans, "ban")} in total` : "",
  });

  drawTimeline();
  const t = state.timeline;
  const total = t.attempts.reduce((a, b) => a + b, 0);
  $("timeline-note").textContent = total ? `Last 30 ${state.live ? "" : "simulated "}minutes, one point per minute.` :
    "No activity in the last 30 minutes.";

  const max = Math.max(1, ...state.categories.map((x) => x.ips));
  $("category-bars").innerHTML = state.categories.map((cat) => `
    <div class="hbar-row"><span>${esc(cat.name)}</span><span class="count">${plural(cat.ips, "IP")}</span>
    <div class="hbar-track"><div class="hbar-fill${cat.name.startsWith("Lookalike") ? " lk" : ""}" style="width:${(100 * cat.ips / max).toFixed(0)}%"></div></div></div>`).join("");

  const top = state.top.slice(0, 5);
  $("top5").innerHTML = top.length ? `<table class="table compact"><thead><tr><th>IP</th><th>Score</th><th>Attack type</th><th>Windows</th><th>State</th></tr></thead><tbody>` +
    top.map((ip) => `<tr><td class="mono">${esc(ip.ip)}</td><td>${scoreCell(ip.score, ip.severity)}</td><td>${categoryText(ip.category)}</td><td>${windowMeter(ip)}</td><td>${ip.banned ? '<span class="badge blocked">Blocked</span>' : '<span class="dim">Watching</span>'}</td></tr>`).join("") +
    "</tbody></table>" : '<p class="empty">No IP has a threat score yet.</p>';

  $("alerts-overview").innerHTML = alertItems(state.alerts, 14);
}

/* ---------------- Live login ---------------- */

async function loadMe() {
  try {
    const { json } = await api("/api/auth/me");
    me = json;
    renderSession();
    renderLogin();
    refreshIpStatus();
  } catch (e) { /* offline: the banner says so */ }
}

function renderSession() {
  const box = $("session-box");
  box.hidden = !(me && me.authenticated);
  if (me && me.authenticated) {
    $("session-user").textContent = me.username;
    $("session-meta").textContent = `Since ${me.since.slice(11)} from ${me.session_ip}. Ends after ${duration(me.seconds_left)} without activity.`;
  }
}

// The IP whose status is shown: the simulated one (dev mode) or the real one.
function shownIp() {
  const typed = $("auth-ip").value.trim();
  if (state && state.dev_mode && /^\d{1,3}(\.\d{1,3}){3}$/.test(typed)) return typed;
  return lastAuthIp && !(state && state.dev_mode && typed) ? lastAuthIp : (me ? me.client_ip : "");
}

function renderLogin() {
  if (!state) return;
  const dev = !!state.dev_mode;
  $("dev-box").hidden = !dev;
  const ip = shownIp();
  $("ip-addr").textContent = ip || "–";
  const events = state.events.filter((e) => e.ip === ip).slice(0, 12);
  $("ip-events").innerHTML = events.map((e) => `<tr><td class="mono dim">${esc(shortTime(e.time))}</td><td>${esc(e.username)}</td><td>${e.blocked ? '<span class="stop">Refused</span>' : statusCell(e.status)}</td><td>${labelCell(e)}</td><td class="num">${e.score.toFixed(1)}</td></tr>`).join("");
  $("ip-events-empty").hidden = events.length > 0;
  updateCountdown();
}

let ipRequest = 0;
async function refreshIpStatus() {
  const ip = shownIp();
  if (!ip) return;
  const ticket = ++ipRequest;
  try {
    const { json } = await api("/api/ip?ip=" + encodeURIComponent(ip));
    if (ticket === ipRequest && json && json.ban_score !== undefined) renderIpStatus(ip, json);
  } catch (e) { /* ignore */ }
}

function renderIpStatus(ip, info) {
  const ban = info.ban_score;
  const rec = info.known ? info.record : null;
  const score = rec ? rec.score : 0;
  $("ip-score").textContent = score.toFixed(1);
  $("ip-of").textContent = `of ${ban} to block`;
  const scale = ban * 1.2;                                   // leave room past the ban line
  const fill = $("ip-meter-fill");
  fill.style.width = Math.min(100, (100 * score) / scale).toFixed(1) + "%";
  fill.className = "meter-fill " + (rec ? (rec.banned ? "critical" : score >= ban * 0.4 ? rec.severity : "") : "");
  $("ip-meter-line").style.left = ((100 * ban) / scale).toFixed(1) + "%";

  const pill = $("ip-state");
  if (rec && rec.banned) {
    pill.textContent = "Blocked";
    pill.className = "state-pill blocked";
    $("ip-label").textContent = `AuthShield refuses every login from this IP for ${duration(rec.ban_remaining)} more. Reason: ${rec.category}.`;
  } else if (rec && (rec.categories.length || score >= ban * 0.4)) {
    pill.textContent = "Suspicious";
    pill.className = "state-pill watch";
    $("ip-label").textContent = rec.categories.length ? `Flagged: ${rec.categories.join(", ")}.` :
      `${Math.max(0, ban - score).toFixed(1)} more points and this IP is blocked.`;
  } else {
    pill.textContent = "Allowed";
    pill.className = "state-pill";
    $("ip-label").textContent = rec ? `${plural(rec.failed, "failed attempt")} so far. Each failure adds points; they fade as time passes.` :
      "No attempts from this IP yet.";
  }
  const s = state ? state.settings : null;
  $("ip-facts").innerHTML = !rec ? "" : [
    ["Last 10 s", `${rec.short} / ${s ? s.short_threshold : ""}`],
    ["Last 10 min", `${rec.medium} / ${s ? s.medium_threshold : ""}`],
    ["Last hour", `${rec.long} / ${s ? s.long_threshold : ""}`],
    ["Failed / OK", `${rec.failed} / ${rec.successes}`],
    ["Usernames tried", rec.distinct_usernames],
    ["Lookalike names", rec.lookalike_names],
    ["Refused", rec.blocked_attempts],
    ["Times blocked", rec.times_banned],
  ].map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join("");
}

function setAuthMode(mode) {
  authMode = mode;
  document.querySelectorAll("[data-auth-mode]").forEach((b) => {
    const on = b.dataset.authMode === mode;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  $("auth-submit").textContent = mode === "login" ? "Sign in" : "Create account";
  $("register-hint").hidden = mode !== "register";
  $("auth-password").autocomplete = mode === "login" ? "current-password" : "new-password";
  $("auth-result").hidden = true;
}

function showResult(kind, title, detail) {
  const box = $("auth-result");
  box.hidden = false;
  box.className = "result " + kind;
  box.innerHTML = `<b>${esc(title)}</b>${esc(detail || "")}`;
}

// Red result box with a running countdown until the block ends.
function showBlocked(title, detail, seconds) {
  blockedUntil = Date.now() + seconds * 1000;
  showResult("blocked", title, detail);
  $("auth-result").insertAdjacentHTML("beforeend", '<div class="detail" id="block-countdown"></div>');
}

function updateCountdown() {
  if (!blockedUntil) return;
  const left = Math.round((blockedUntil - Date.now()) / 1000);
  const el = $("block-countdown");
  if (left <= 0) {
    blockedUntil = 0;
    if (el) el.textContent = "The block has ended. You can try again.";
    return;
  }
  if (el) el.textContent = `Try again in ${duration(left)}.`;
}

async function submitAuth(e) {
  e.preventDefault();
  const form = $("auth-form");
  const data = { username: form.username.value.trim(), password: form.password.value };
  if (state && state.dev_mode && form.client_ip.value.trim()) data.client_ip = form.client_ip.value.trim();
  if (!data.username || !data.password) {
    showResult("fail", "Enter a username and a password.");
    return;
  }
  const button = $("auth-submit");
  button.disabled = true;
  try {
    const path = authMode === "login" ? "/api/auth/login" : "/api/auth/register";
    const { status, json } = await api(path, data);
    if (json.ip) lastAuthIp = json.ip;
    const det = json.detector ? ` Threat score ${json.detector.score.toFixed(1)} of ${json.detector.ban_score}.` : "";
    if (authMode === "register") {
      if (status === 201) {
        showResult("ok", "Account created", "You can sign in now.");
        setTimeout(() => setAuthMode("login"), 900);
        form.password.value = "";
      } else if (status === 429) showBlocked("Blocked by AuthShield", " ", json.retry_after);
      else showResult("fail", "Not created", json.error);
    } else if (status === 200) {
      blockedUntil = 0;
      showResult("ok", json.message, `HTTP 200. A session cookie was set (HttpOnly).${det}`);
      form.password.value = "";
      loadMe();
    } else if (status === 429) {
      showBlocked("Blocked by AuthShield", `HTTP 429 for ${json.ip}. The password was not even checked.`, json.retry_after);
    } else if (status === 401) {
      if (json.blocked_now) showBlocked("Wrong password, and now blocked", `HTTP 401. This attempt pushed the IP over the ban score.${det}`, json.retry_after);
      else showResult("fail", json.error, `HTTP 401.${det}`);
    } else showResult("fail", json.error || "Request failed", `HTTP ${status}.`);
    updateCountdown();
  } catch (err) {
    showResult("fail", "Cannot reach detector.exe");
  } finally {
    button.disabled = false;
    refresh();
  }
}

/* ---------------- Live monitoring ---------------- */

function eventMatches(e, filter, search) {
  if (search && !e.ip.includes(search) && !e.username.toLowerCase().includes(search)) return false;
  switch (filter) {
    case "all": return true;
    case "failed": return e.status === "FAILED";
    case "success": return e.status === "SUCCESS";
    case "blocked": return e.blocked;
    case "suspicious": return e.blocked || !["Normal", "Failed login"].includes(e.label);
    default: return e.label === filter;
  }
}

function eventRows(events, withScore) {
  return events.map((e) => `<tr><td class="mono dim">${esc(e.time)}</td><td class="mono">${esc(e.ip)}</td><td>${esc(e.username)}</td><td>${statusCell(e.status)}</td><td>${labelCell(e)}</td>${withScore ? `<td class="num">${e.score.toFixed(1)}</td>` : ""}</tr>`).join("");
}

function renderLive() {
  const search = $("live-search").value.trim().toLowerCase();
  const filter = $("live-filter").value;
  const shown = state.events.filter((e) => eventMatches(e, filter, search));
  $("live-body").innerHTML = eventRows(shown.slice(0, 200), true);
  $("live-empty").hidden = shown.length > 0;
  $("live-empty").textContent = state.events.length ? "No events match the search or filter." :
    "No events yet. Sign in on Live login, or start a simulation.";
  $("live-count").textContent = state.events.length ? `${Math.min(shown.length, 200)} of ${fmt(state.events.length)} recent events` : "";
}

/* ---------------- Threat intelligence ---------------- */

function renderIntel() {
  $("intel-body").innerHTML = state.top.map((ip, i) => `<tr>
    <td class="dim">${i + 1}</td><td class="mono">${esc(ip.ip)}</td><td>${scoreCell(ip.score, ip.severity)}</td>
    <td>${severityBadge(ip.severity)}</td>
    <td>${ip.categories.length ? ip.categories.map((c) => categoryText(c)).join(", ") : '<span class="dim">Not classified</span>'}</td>
    <td>${windowMeter(ip)}</td><td class="num">${ip.failed}</td><td class="num">${ip.distinct_usernames}</td>
    <td>${ip.banned ? '<span class="badge blocked">Blocked</span>' : '<span class="dim">Watching</span>'}</td></tr>`).join("");
  $("intel-empty").hidden = state.top.length > 0;

  const lk = state.lookalike;
  $("lk-body").innerHTML = lk.recent.map((f) => `<tr>
    <td class="mono"><b>${esc(f.name)}</b></td><td class="mono">${esc(f.target)} <span class="dim">${f.target_kind === "protected" ? "protected" : "account"}</span></td>
    <td class="num">${pct0(f.similarity)}</td><td class="num" title="after normalising / raw letters">${f.distance} <span class="dim">/ ${f.raw_distance}</span></td>
    <td class="wrap">${esc(f.reason)}${f.forgiven ? ' <span class="dim">(real user, forgiven)</span>' : ""}</td>
    <td class="num">${f.attempts}</td><td class="mono">${esc(f.last_ip)}</td><td class="mono dim">${esc(shortTime(f.last_seen))}</td></tr>`).join("");
  $("lk-empty").hidden = lk.recent.length > 0;
  $("lk-summary").textContent = `${plural(lk.references, "reference name")}, ${plural(lk.dp_tables, "DP table")} filled, ${fmt(lk.memo_hits)} memo hits`;

  const list = $("protected-list");
  const key = lk.protected.join(",");
  if (list.dataset.key !== key) {
    list.dataset.key = key;
    list.innerHTML = lk.protected.map((n) => `<span class="chip static mono">${esc(n)}<button type="button" class="x" data-unprotect="${esc(n)}" aria-label="Remove ${esc(n)}">×</button></span>`).join("");
  }
  $("protected-note").textContent = `Registered accounts (${fmt(lk.registered)}) are checked too, but not listed here.`;
}

async function runDp() {
  const form = $("dp-form");
  const data = { name: form.name.value.trim(), mode: dpMode === "raw" ? "raw" : "" };
  if (form.target.value.trim()) data.target = form.target.value.trim();
  if (!data.name) return;
  try {
    const { json } = await api("/api/lookalike/check", data);
    renderDp(json);
  } catch (e) { toast("Cannot reach detector.exe", true); }
}

function renderDp(r) {
  const box = $("dp-result");
  if (!r || r.ok === false) { box.innerHTML = `<p class="fine">${esc(r ? r.error : "")}</p>`; return; }
  if (!r.target) {
    box.innerHTML = `<div class="dp-verdict"><span class="big no">${r.is_known ? "A known name" : "No lookalike"}</span><span class="dim">${r.is_known ? "It is itself a protected or registered name." : "Nothing within the thresholds."}</span></div>`;
    return;
  }
  const t = r.table;
  const path = new Set(t.path.map(([i, j]) => i + "," + j));
  let html = `<div class="dp-verdict"><span class="big ${r.is_lookalike ? "yes" : "no"}">${r.is_lookalike ? "Lookalike" : "Not a lookalike"}</span>
    <span><b>${esc(r.name)}</b> vs <b>${esc(r.target)}</b></span>
    <span class="dim">similarity ${pct0(r.similarity)}, ${r.distance} edit${r.distance === 1 ? "" : "s"} after normalising, ${r.raw_distance} on raw letters</span></div>
    <p class="fine">${esc(r.reason)}. Rule: at most ${r.rule.max_distance} edits and at least ${pct0(r.rule.min_similarity)} similar.</p>`;
  html += `<div class="dp-scroll"><table class="dp" aria-label="Dynamic programming table"><tr><th></th><th>ε</th>${[...t.b].map((c) => `<th>${esc(c)}</th>`).join("")}</tr>`;
  t.cells.forEach((row, i) => {
    html += `<tr><th>${i === 0 ? "ε" : esc(t.a[i - 1])}</th>` + row.map((v, j) => {
      const cls = [path.has(i + "," + j) ? "path" : "", i === t.a.length && j === t.b.length ? "end" : ""].join(" ").trim();
      return `<td${cls ? ` class="${cls}"` : ""}>${v}</td>`;
    }).join("") + "</tr>";
  });
  html += "</table></div>";
  html += `<div class="dp-steps">${t.steps.map((s) => s.op === "match" ? `<span>${esc(s.a)}</span>` :
    `<span class="edit" title="${esc(s.op)}">${s.op === "substitute" ? esc(s.a) + "→" + esc(s.b) : s.op === "delete" ? "−" + esc(s.a) : "+" + esc(s.b)}</span>`).join("")}</div>`;
  html += `<p class="fine">${t.mode === "normalized" ? "Table on the normalised names (rn→m, 0→o, 1/i→l …)." : "Table on the raw lowercase letters."} Highlighted cells: the cheapest path, found by walking back from the bottom-right cell.</p>`;
  box.innerHTML = html;
}

/* ---------------- Blocked IPs ---------------- */

function renderBlocked() {
  $("blocked-body").innerHTML = state.blocked.map((b) => `<tr>
    <td class="mono">${esc(b.ip)}</td><td>${categoryText(b.reason)}</td><td class="num">${b.score.toFixed(1)}</td>
    <td class="mono dim">${esc(b.blocked_at)}</td>
    <td><div class="score"><b>${duration(b.remaining)}</b><div class="score-bar"><span class="critical" style="width:${b.duration ? (100 * b.remaining / b.duration).toFixed(0) : 0}%"></span></div></div></td>
    <td><button class="btn btn-danger" data-unblock="${esc(b.ip)}">Unblock</button></td></tr>`).join("");
  $("blocked-empty").hidden = state.blocked.length > 0;
}

/* ---------------- Attack simulator ---------------- */

function renderSimulator() {
  const c = state.counters, p = state.progress;
  setTexts({ "m-events": fmt(c.total_attempts), "m-alerts": fmt(c.alerts), "m-bans": fmt(c.total_bans), "m-blockedev": fmt(c.blocked_events) });
  $("sim-progress").textContent = state.live ? "Live mode: start a simulation to replay again" :
    p.total ? `${fmt(p.processed)} / ${fmt(p.total)} events` : "";
  $("sim-feed").innerHTML = eventRows(state.events.slice(0, 40), false);
  $("sim-empty").hidden = state.events.length > 0;
  const ps = state.parse;
  $("parse-info").textContent = ps.is_csv || ps.lines
    ? `Last file: ${ps.events} events, ${ps.malformed} malformed line(s) skipped${ps.first_bad_line ? " (first at line " + ps.first_bad_line + ")" : ""}.`
    : "";
}

/* ---------------- Performance ---------------- */

const TECHNIQUE_EXAMPLES = {
  "Look-alike characters": "g00gle, rnicrosoft", "Swapped letters": "mircosoft, googel",
  "Missing letter": "suport", "Extra letter": "admiin", "Changed letter": "gitbub",
};

function renderPerformance() {
  const ev = state.evaluation;
  $("eval-results").hidden = !ev;
  $("eval-empty").hidden = !!ev;
  if (ev) {
    drawBarChart($("chart-eval"), ev.types.map((t) => t.name.replace(" / Typosquatting", "")),
      [{ values: ev.types.map((t) => t.proposed_detect), color: "#38BDF8" },
       { values: ev.types.map((t) => t.baseline_detect), color: "#64748B" }]);
    $("eval-body").innerHTML = ev.types.map((t) => `<tr><td>${esc(t.name)}</td><td class="num">${t.ips}</td>
      <td class="num">${pct(t.proposed_detect)}</td><td class="num">${pct(t.proposed_fnr)}</td><td class="num">${pct(t.proposed_correct)}</td><td class="num">${pct(t.proposed_blocked)}</td>
      <td class="num">${pct(t.baseline_detect)}</td><td class="num">${duration(t.proposed_delay)}</td>
      <td class="num">${t.baseline_delay === null ? '<span class="dim">never</span>' : duration(t.baseline_delay)}</td></tr>`).join("");
    $("eval-facts").innerHTML = `
      <dt>Normal IPs checked</dt><dd>${fmt(ev.normal_ips)}</dd>
      <dt>False alarms, multi-window</dt><dd>${pct(ev.proposed_fp)}</dd>
      <dt>Wrongly blocked, multi-window</dt><dd>${pct(ev.proposed_fp_blocked)}</dd>
      <dt>False alarms, baseline</dt><dd>${pct(ev.baseline_fp)}</dd>
      <dt>Missed attackers, multi-window</dt><dd>${pct(ev.proposed_fnr)}</dd>
      <dt>Missed attackers, baseline</dt><dd>${pct(ev.baseline_fnr)}</dd>
      <dd class="sep"></dd>
      <dt>Speed, multi-window</dt><dd>${fmt(Math.round(ev.proposed_eps))} events/s</dd>
      <dt>Speed, baseline</dt><dd>${fmt(Math.round(ev.baseline_eps))} events/s</dd>
      <dt>Lookalike checks</dt><dd>${fmt(Math.round(ev.lookalike.checks_per_second))} names/s</dd>`;
    const lk = ev.lookalike;
    $("lk-eval-body").innerHTML = lk.techniques.map((t) => `<tr><td>${esc(t.name)}</td><td class="mono dim">${esc(TECHNIQUE_EXAMPLES[t.name] || "")}</td>
      <td class="num">${t.variants}</td><td class="num">${pct(t.detected)}</td><td class="num">${pct(t.right_target)}</td></tr>`).join("") +
      `<tr><td>Ordinary usernames</td><td class="mono dim">priya.sharma, rahul42</td><td class="num">${fmt(lk.legit_names)}</td><td class="num">${pct(lk.legit_flagged / Math.max(1, lk.legit_names))} flagged</td><td class="num dim">–</td></tr>`;
    $("lk-eval-note").textContent = `${lk.references} protected names, at most ${lk.max_distance} edits, at least ${lk.min_similarity}% similar`;
    $("eval-note").textContent = `Seed ${ev.seed}, ${ev.runs} simulated runs, ${fmt(ev.events)} events. ` +
      "Swapped letters count as 2 edits in Levenshtein distance, so short swapped names fall under the similarity rule. " +
      "The baseline is faster because it does much less work per event.";
  }
  renderDsa();
}

function renderDsa() {
  const d = state.dsa;
  $("dsa-tables").innerHTML = d.hash_tables.map((t) => `<tr><td>${esc(t.name)}</td><td class="dim">${esc(t.purpose)}</td>
    <td class="num">${fmt(t.count)}</td><td class="num">${fmt(t.buckets)}</td><td class="num">${t.load.toFixed(2)}</td><td class="num">${t.longest_chain}</td></tr>`).join("");
  const card = (title, sub, big, text) => `<div class="dsa-card"><h3>${title}<span>${sub}</span></h3><div class="big">${big}</div><p>${text}</p></div>`;
  $("dsa-grid").innerHTML = [
    card("Max heap", "ranking", fmt(d.heap.size), `IPs ranked by score. Height ${d.heap.height}, so an update costs at most ${d.heap.height} swaps.`),
    card("Deques", "sliding windows", fmt(d.deques.timestamps), `Failure timestamps in ${fmt(d.deques.ips * 3)} windows (${fmt(d.deques.slots)} slots allocated).`),
    card("Circular queue", "bans", `${d.ban_queue.active} / ${fmt(d.ban_queue.capacity)}`, `Active bans; front ${d.ban_queue.front}, rear ${d.ban_queue.rear}. Bans end in FIFO order.`),
    card("Linked list", "alerts", `${d.alert_list.size} / ${d.alert_list.max}`, `Newest first; ${fmt(d.alert_list.created)} alerts created, the oldest are trimmed.`),
    card("Dynamic programming", "edit distance", fmt(d.dp.tables), `DP tables filled (${fmt(d.dp.cells)} cells). ${fmt(d.dp.pruned)} pairs skipped by the length rule, ${fmt(d.dp.memo_hits)} answers from the memo.`),
    card("Stack", "undo", `${d.undo_stack.size} / ${d.undo_stack.capacity}`, "Old settings for Undo, last in first out."),
    card("Ring buffer", "live table", `${d.live_ring.size} / ${d.live_ring.capacity}`, "Recent events; the oldest is overwritten when full."),
  ].join("");
}

/* ---------------- Settings ---------------- */

function renderSettings() {
  $("btn-undo").textContent = state.undo_available ? `Undo last change (${state.undo_available})` : "Undo last change";
  $("btn-undo").disabled = !state.undo_available;
  const f = state.settings.fixed;
  $("fixed-rules").textContent = `Fixed rules: credential stuffing needs ${f.stuffing_usernames} usernames and ${f.stuffing_min_failures} failures in 1 h; ` +
    `a distributed attack needs ${f.distributed_ips} IPs failing on one username in 1 h, each at least ${f.distributed_min_failures} times.`;
  if (settingsLoaded) return;
  const s = state.settings, form = $("settings-form");
  form.short.value = s.short_threshold; form.medium.value = s.medium_threshold; form.long.value = s.long_threshold;
  form.score.value = s.score_threshold; form.ban.value = s.ban_duration;
  for (const key of ["short", "medium", "long", "username", "target", "recent", "lookalike"]) form["w_" + key].value = s.weights[key];
  form.lk_enabled.checked = s.lookalike.enabled;
  form.lk_distance.value = s.lookalike.max_distance;
  form.lk_similarity.value = s.lookalike.min_similarity;
  form.lk_min_length.value = s.lookalike.min_length;
  settingsLoaded = true;
}

/* ---------------- charts (hand-drawn on <canvas>) ---------------- */

function prepareCanvas(canvas) {
  const ratio = window.devicePixelRatio || 1;
  if (!canvas.dataset.height) canvas.dataset.height = canvas.getAttribute("height") || "220";
  const width = canvas.clientWidth, height = Number(canvas.dataset.height);
  canvas.width = Math.round(width * ratio);
  canvas.height = Math.round(height * ratio);
  canvas.style.height = height + "px";
  const ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);
  ctx.font = "11px " + getComputedStyle(document.body).fontFamily;
  return { ctx, width, height };
}

// Top of the y axis: 4 x a "round" step (1, 2, 5, 10 ...).
function niceMax(value) {
  const rough = Math.max(1, value / 4);
  const power = Math.pow(10, Math.floor(Math.log10(rough)));
  for (const m of [1, 2, 5, 10]) if (m * power >= rough) return 4 * m * power;
  return 4 * rough;
}

// Shared by both charts: four horizontal grid lines with a label each.
function drawGrid(ctx, left, right, top, plotH, labelOf) {
  ctx.strokeStyle = "#253149"; ctx.fillStyle = "#64748B"; ctx.lineWidth = 1; ctx.textAlign = "right";
  for (let i = 0; i <= 4; i++) {
    const y = top + plotH - (plotH * i) / 4;
    ctx.beginPath(); ctx.moveTo(left, y + 0.5); ctx.lineTo(right, y + 0.5); ctx.stroke();
    ctx.fillText(labelOf(i), left - 6, y + 4);
  }
}

let timelineGeometry = null;
function drawTimeline() {
  const canvas = $("chart-timeline"), t = state.timeline;
  const { ctx, width, height } = prepareCanvas(canvas);
  const left = 34, right = 8, top = 10, bottom = 22;
  const plotW = width - left - right, plotH = height - top - bottom;
  const max = niceMax(Math.max(1, ...t.attempts));
  drawGrid(ctx, left, width - right, top, plotH, (i) => String(Math.round((max * i) / 4)));
  const n = t.labels.length, step = plotW / Math.max(1, n - 1);
  t.labels.forEach((label, i) => {
    if (i % 5 !== 0 && i !== n - 1) return;
    ctx.textAlign = i === n - 1 ? "right" : i === 0 ? "left" : "center";
    ctx.fillText(i === n - 1 ? "now" : label, left + i * step, height - 6);
  });
  const xy = (v, i) => [left + i * step, top + plotH - (plotH * v) / max];
  const trace = (values) => { ctx.beginPath(); values.forEach((v, i) => ctx.lineTo(...xy(v, i))); };
  // attempts: a soft area; failed and suspicious: lines on top
  trace(t.attempts);
  ctx.lineTo(left + (n - 1) * step, top + plotH); ctx.lineTo(left, top + plotH); ctx.closePath();
  ctx.fillStyle = "rgba(100, 116, 139, 0.22)"; ctx.fill();
  for (const [values, color, w] of [[t.attempts, "rgba(148,163,184,0.7)", 1.2], [t.failed, "#F59E0B", 2], [t.suspicious, "#EF4444", 2]]) {
    ctx.strokeStyle = color; ctx.lineWidth = w;
    trace(values); ctx.stroke();
  }
  timelineGeometry = { left, step, n, width, top, plotH };
}

function timelineHover(e) {
  if (!state || !timelineGeometry) return;
  const g = timelineGeometry, rect = e.target.getBoundingClientRect();
  const i = Math.round((e.clientX - rect.left - g.left) / g.step);
  const tip = $("timeline-tip");
  if (i < 0 || i >= g.n) { tip.hidden = true; return; }
  const t = state.timeline;
  tip.hidden = false;
  tip.innerHTML = `${esc(t.labels[i])}<br>Attempts <b>${t.attempts[i]}</b>, failed <b>${t.failed[i]}</b>, suspicious <b>${t.suspicious[i]}</b>`;
  const x = g.left + i * g.step;
  tip.style.left = Math.min(Math.max(0, x - tip.offsetWidth / 2), g.width - tip.offsetWidth) + "px";
}

function drawBarChart(canvas, labels, series) {
  const { ctx, width, height } = prepareCanvas(canvas);
  const left = 40, right = 8, top = 10, bottom = 26;
  const plotW = width - left - right, plotH = height - top - bottom;
  drawGrid(ctx, left, width - right, top, plotH, (i) => i * 25 + "%");
  const group = plotW / labels.length, barW = Math.min(30, (group - 18) / series.length);
  labels.forEach((label, g) => {
    const x0 = left + g * group + (group - barW * series.length) / 2;
    series.forEach((s, k) => {
      const v = s.values[g] || 0, h = plotH * v;
      ctx.fillStyle = s.color;
      ctx.fillRect(x0 + k * barW + 1, top + plotH - h, barW - 2, Math.max(h, v > 0 ? 1 : 0));
    });
    ctx.fillStyle = "#94A3B8"; ctx.textAlign = "center";
    ctx.fillText(label, left + g * group + group / 2, height - 8);
  });
}

/* ---------------- event wiring ---------------- */

function randomIp() {
  const r = () => 1 + Math.floor(Math.random() * 254);
  return `198.51.100.${r()}`;
}

function wire() {
  document.addEventListener("click", (e) => {
    const action = e.target.closest("[data-action]");
    if (action) post("/api/" + action.dataset.action);      // start, pause, reset, clear
    const unblock = e.target.closest("[data-unblock]");
    if (unblock) post("/api/unblock", { ip: unblock.dataset.unblock });
    const unprotect = e.target.closest("[data-unprotect]");
    if (unprotect) post("/api/lookalike/unprotect", { name: unprotect.dataset.unprotect });
    const fillIp = e.target.closest("[data-fill-ip]");
    if (fillIp) { $("auth-ip").value = fillIp.dataset.fillIp === "random" ? randomIp() : fillIp.dataset.fillIp; lastAuthIp = ""; renderLogin(); refreshIpStatus(); }
    const fillUser = e.target.closest("[data-fill-user]");
    if (fillUser) { $("auth-username").value = fillUser.dataset.fillUser; $("auth-password").focus(); }
    const mode = e.target.closest("[data-auth-mode]");
    if (mode) setAuthMode(mode.dataset.authMode);
    const dp = e.target.closest("[data-dp-mode]");
    if (dp) {
      dpMode = dp.dataset.dpMode;
      document.querySelectorAll("[data-dp-mode]").forEach((b) => b.classList.toggle("active", b === dp));
      runDp();
    }
  });
  $("speed-select").addEventListener("change", (e) => post("/api/speed", { speed: e.target.value }));
  $("live-search").addEventListener("input", renderLive);
  $("live-filter").addEventListener("change", renderLive);
  $("chart-timeline").addEventListener("mousemove", timelineHover);
  $("chart-timeline").addEventListener("mouseleave", () => ($("timeline-tip").hidden = true));

  // Live login
  $("auth-form").addEventListener("submit", submitAuth);
  $("pw-toggle").addEventListener("click", () => {
    const input = $("auth-password"), show = input.type === "password";
    input.type = show ? "text" : "password";
    $("pw-toggle").textContent = show ? "Hide" : "Show";
    $("pw-toggle").setAttribute("aria-label", show ? "Hide password" : "Show password");
  });
  $("auth-ip").addEventListener("input", () => { lastAuthIp = ""; renderLogin(); refreshIpStatus(); });
  $("btn-logout").addEventListener("click", async () => {
    await api("/api/auth/logout", {});
    toast("Signed out");
    loadMe();
  });

  // Threat intelligence
  $("dp-form").addEventListener("submit", (e) => { e.preventDefault(); runDp(); });
  $("protect-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = e.target.name.value.trim();
    if (!name) return;
    const answer = await post("/api/lookalike/protect", { name });
    if (answer && answer.ok) e.target.name.value = "";
  });

  $("sim-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.target).entries());
    const answer = await post("/api/simulate", data);
    if (answer && answer.ok) toast(`Simulation started: ${fmt(answer.events)} events generated by C`);
  });
  $("btn-sample").addEventListener("click", async () => {
    const answer = await post("/api/load_sample");
    if (answer && answer.ok) toast(`Sample log loaded: ${answer.events} events, ${answer.malformed} malformed line(s) skipped`);
  });
  $("csv-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    if (file.size > 4 * 1024 * 1024) { toast("File is larger than 4 MB", true); return; }
    const text = await file.text();            // raw text goes to C, which parses it
    const answer = await post("/api/upload?name=" + encodeURIComponent(file.name), null, text);
    if (answer && answer.ok) toast(`${file.name}: ${answer.events} events, ${answer.malformed} malformed line(s) skipped`);
    e.target.value = "";
  });

  $("btn-eval-seed").addEventListener("click", () => { $("eval-seed").value = String(Math.floor(1 + Math.random() * 999999)); });
  $("btn-eval").addEventListener("click", async () => {
    const button = $("btn-eval");
    button.disabled = true;
    $("eval-status").textContent = "Running both detectors in C…";
    const started = performance.now();
    const answer = await post("/api/evaluate", { seed: $("eval-seed").value, seeds: $("eval-seeds").value, events: $("eval-events").value });
    button.disabled = false;
    $("eval-status").textContent = answer && answer.ok
      ? `Finished in ${((performance.now() - started) / 1000).toFixed(1)} s (seed ${answer.evaluation.seed}, ${fmt(answer.evaluation.events)} events)` : "";
  });

  // Every settings button: send it to C, then refill the form with C's values.
  const changeSettings = async (path, data) => { await post(path, data); settingsLoaded = false; };
  $("settings-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.target));
    data.lk_enabled = e.target.lk_enabled.checked ? "1" : "0";   // unchecked boxes are not sent by FormData
    changeSettings("/api/settings", data);
  });
  $("btn-undo").addEventListener("click", () => changeSettings("/api/settings/undo"));
  $("btn-defaults").addEventListener("click", () => changeSettings("/api/settings/defaults"));
  window.addEventListener("resize", render);
  setInterval(updateCountdown, 1000);
}

wire();
showPage(location.hash.slice(1) || "overview");
if (location.protocol === "file:") {
  // Opened by double-clicking index.html: the browser cannot talk to the C
  // program this way, so explain the right way instead of polling.
  $("offline").hidden = false;
  $("offline").innerHTML = "You opened <code>index.html</code> as a file, so it cannot talk to the C program. " +
    "Run <code>.\\run.bat</code> in the project folder, then type <b>http://localhost:8080</b> into the address bar.";
  $("mode-pill").textContent = "Not connected";
} else {
  refresh();
  loadMe();
  setInterval(refresh, 1000);
}
