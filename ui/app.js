"use strict";
const el = id => document.getElementById(id);
el("local-checks").addEventListener("click", () => {
  toggleMenu(false);
  send("localChecks");
});
const scopes = {
  quick: ["Quick scan", "Recommended for routine checks. Scan startup locations and all of Downloads."],
  recent: ["Recent scan", "Check startup locations and only the files added or changed in Downloads in the last 24 hours."],
  full: ["Full scan", "Check accessible files on your Mac’s startup disk. Large disks can take hours. Connected drives are excluded."],
  home: ["Home folder", "Check the files in your home folder, including documents, downloads, and apps."],
  custom: ["Files & folders", "Choose files or folders, or drag them here from Finder."]
};
const phases = {
  starting: ["Starting scan", "Getting ready to check files on this Mac."],
  waiting: ["Waiting for the scanner", "Another local check is using ClamAV. This scan will start automatically."],
  updating: ["Checking for updates", "Checking ClamAV’s official threat lists. The first download can take a few minutes."],
  loading: ["Preparing the scanner", "The update check passed. Getting the detection engine ready."],
  scanning: ["Scanning your files", "You can keep working. We’ll show the results here."]
};
let scope = "quick", selection = [], reports = [], active = false, returnToHistory = false;
let scanID, scanQueue = [], scanSubmitting = false, scanFromReview = false;
let scanScopeInFlight, automaticScan = false;
let elapsedTimer, scanClock, careClock, retryTimer, lastProgressTime, combinedReportID;
// Share a single visible clock. Work and error handling stay native when hidden.
function syncClocks() {
  window.clearInterval(elapsedTimer);
  elapsedTimer = undefined;
  const hidden = document.hidden;
  document.documentElement.classList.toggle("window-hidden", hidden);
  if (hidden || !(scanClock || careClock)) return;
  const tick = () => { scanClock?.(); careClock?.(); };
  tick();
  elapsedTimer = window.setInterval(tick, 1000);
}
document.addEventListener("visibilitychange", syncClocks);
const backgroundReports = new Map();
const unsavedReports = new Map();
let historyFilter = "all";
let historyIncomplete = false;
function node(tag, text, cls) {
  const item = document.createElement(tag);
  item.textContent = text;
  if (cls) item.className = cls;
  return item;
}
function send(action, extra = {}) {
  const bridge = window.webkit?.messageHandlers?.scanner;
  if (!bridge) {
    error("Open Mac Scanner from Applications to run a scan.");
    return false;
  }
  bridge.postMessage({action, ...extra});
  return true;
}
function error(message) {
  el("alert").textContent = message;
  el("alert").hidden = !message;
  if (message) el("alert").scrollIntoView({block:"nearest"});
}
function showScreen(id) {
  window.clearTimeout(retryTimer);
  for (const section of ["overview", "home", "working", "results", "history", "care"]) el(section).hidden = section !== id;
  const destination = id === "care" ? careTab : id === "overview" ? id :
    id === "history" || (id === "results" && returnToHistory) ? "history" : "scan";
  setNavigation(destination, {results:"Scan report"}[id]);
  el("activity").open = false;
  refreshActivity();
  toggleMenu(false);
  el("care-feedback").hidden = true;
  error("");
  el("workspace-content").scrollTop = 0;
  if (id === "overview") renderOverview();
}
function toggleMenu(open) {
  el("navigation").classList.toggle("expanded", open);
  el("menu-toggle").setAttribute("aria-expanded", String(open));
  el("menu-toggle").setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
}
function setNavigation(destination, title) {
  for (const button of document.querySelectorAll("[data-destination]")) {
    const selected = button.dataset.destination === destination;
    if (selected) {
      button.setAttribute("aria-current", "page");
      if (button.id === "startup-nav" || el("maintenance").contains(button)) setMoreTools(true);
      el("nav-group").textContent = button.parentElement.querySelector("h2").textContent;
      el("nav-page").textContent = title || button.querySelector("span").textContent;
    } else button.removeAttribute("aria-current");

  }
}
function refreshActivity() {
  const entries = [];
  if (active) {
    const state = el("working").dataset;
    const title = state.cancelling ? "Cancelling scan" : state.paused ? "Scan paused" : "Scan running";
    entries.push([title, openScanner, el("work-scope").textContent + " · " + el("work-title").textContent]);
  }
  for (const [op, job] of careJobs) {
    if (op === "integrations") continue;
    const label = job.cancelling ? "Cancelling…" : job.op === "skillCheck" ? "Checking AI skill" : job.label || jobLabels[op];
    entries.push([label, () => {
      if (job.reportID) { focusedJob = op; returnToHistory = true; send("report", {id:job.reportID}); }
      else goCare(job.tab, op);
    }, job.message]);
  }

  const localAlerts = localActivity(entries);
  const status = el("activity-state");
  const pending = historyItems().filter(needsReview).length;
  const review = pending === 1 ? "1 scan needs review" : pending + " scans need review";
  const unread = backgroundReports.size;
  const skills = preflightResults.filter(r => r.unread);
  const skillNotice = skills.length === 1 ? "1 new skill check" : skills.length + " new skill checks";
  const skillAlert = skills.some(r => r.value.verdict !== "no_known_matches");
  const completed = unread === 1 ? "1 new report" : unread + " new reports";
  const taskLabel = entries.length > 1 ? entries.length + " tasks running" : entries[0]?.[0];
  // This menu spans the whole workspace, even when viewing one report or a filtered history.
  status.textContent = taskLabel || (pending ? "All scans · " + pending.toLocaleString() + " to review" :
    skills.length ? skillNotice : localAlerts.length ? "Security review" : unread ? completed : "Activity");
  status.dataset.state = entries.length ? "busy" : pending || skillAlert || localAlerts.length ? "attention" : unread || skills.length ? "new" : "idle";
  if (active && entries.length === 1 && (el("working").dataset.paused || el("working").dataset.cancelling)) status.dataset.state = "idle";
  const badge = el("review-badge");
  badge.hidden = !pending;
  badge.textContent = pending || "";
  badge.setAttribute("aria-label", review);
  el("review-prompt").hidden = !pending && !historyIncomplete;
  el("review-count").textContent = pending ? review : "Scan history incomplete";
  el("review-description").textContent = historyIncomplete
    ? "Some saved reports couldn’t be read. Additional findings may need review."
    : "Review outstanding findings, including earlier scans.";
  const list = el("activity-list");
  list.replaceChildren();
  if (pending) list.append(control(review, () => showHistory("review"), "attention-link"));
  if (!entries.length && !pending && !unread && !skills.length && !localAlerts.length) list.append(node("p", "No tasks running."));
  for (const [label, open, detail] of entries) {
    const button = control(label, open);
    if (detail && label !== detail) button.append(node("small",detail));
    list.append(button);
  }
  for (const scan of scanQueue) {
    const title = scan.automatic ? "New downloads" : scopes[scan.scope][0];
    const path = scan.scope === "custom" ? " · " + (scan.count === 1 ? scan.first.split("/").pop() : scan.count + " items") : "";
    const row = node("div", "", "queued-scan");
    row.append(node("span", title + path + " · Queued"), control("Remove", () => send("removeQueued",{id:scan.id}), "text-button"));
    list.append(row);
  }
  if (localAlerts.length) list.append(node("h2","Security checks"));
  for (const [label,open,detail] of localAlerts) {
    const button=control(label,open,"attention-link");
    button.append(node("small",detail));
    list.append(button);
  }
  if (skills.length) list.append(node("h2",skillNotice));
  for (const result of skills) list.append(skillActivityRow(result));
  if (unread) list.append(node("h2","New reports"));
  for (const report of [...backgroundReports.values()].reverse()) {
    const row = control(headline(report), () => openReport(report));
    row.append(node("small", scopeLabel(report) + " · " + stamp(report.finished)));
    list.append(row);
  }
  for (const action of recentActions) {
    if (action.preflight) {
      if (!action.preflight.unread) list.append(skillActivityRow(action.preflight));
    }
    else list.append(node("p", action.label, "meta"));
  }
}
function skillActivityRow(result) {
  const row = control(verdicts[result.value.verdict], () => {
    goCare("skills");
    const card = el("skill-" + result.id);
    card?.focus({preventScroll:true});
    card?.scrollIntoView({block:"nearest"});
  });
  row.append(node("small", result.label));
  return row;
}
document.addEventListener("pointerdown", event => {
  if (!el("activity").contains(event.target)) el("activity").open = false;
});
function elapsedText(seconds) {
  return Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0") + " elapsed";
}
function openScanner() {
  returnToHistory = false;
  if (active) { showScreen("working"); el("work-title").focus(); return; }
  showScreen("home");
  el("start").focus();
}
el("menu-toggle").onclick = () => toggleMenu(el("menu-toggle").getAttribute("aria-expanded") !== "true");
document.querySelector(".sidebar").addEventListener("focusout", event => {
  if (event.relatedTarget && !event.currentTarget.contains(event.relatedTarget)) toggleMenu(false);
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && el("activity").open) {
    el("activity").open = false;
    el("activity").querySelector("summary").focus();
  }
  if (event.key === "Escape" && el("menu-toggle").getAttribute("aria-expanded") === "true") {
    toggleMenu(false);
    el("menu-toggle").focus();
  }
});
function showPaths(container, paths, makeRow) {
  container.replaceChildren();
  let shown = 0;
  const more = node("button", "", "text-button");
  const appendPage = () => {
    const page = document.createDocumentFragment();
    const end = Math.min(shown + 50, paths.length);
    for (; shown < end; shown++) page.append(makeRow(paths[shown]));
    container.append(page);
    more.hidden = shown === paths.length;
    more.textContent = "Show " + Math.min(50, paths.length - shown) + " more";
  };
  appendPage();
  if (shown < paths.length) {
    more.onclick = appendPage;
    container.after(more);
  }
  return more;
}
let moreSelectedPaths;
function chooseScope(value) {
  scope = value;
  el("scope").dataset.selected = value;
  document.querySelectorAll("[data-scope]").forEach(input => { input.checked = input.dataset.scope === value; });
  const chosen = scope === "custom" && selection.length > 0;
  el("description").textContent = chosen ? "Review your selection, then start the scan." : scopes[scope][1];
  el("selection-details").hidden = !chosen;
  el("choose").hidden = !chosen;
  el("start").textContent = active && (scope !== "custom" || chosen) ? "Add to scan queue" : scope === "custom" ? (chosen ? "Scan selection" : "Choose files or folders…") : "Start " + scopes[scope][0].toLowerCase();
}
function showPhase(phase, scanScope, reveal=true) {
  const entering = !active;
  if (entering) {
    active = true;
    lastProgressTime = null;
    el("cancel").disabled = false;
    el("cancel").textContent = "Cancel scan";
    el("counts").replaceChildren();
    el("scan-rate").hidden = true;
    el("workload").hidden = true;
    showInFlight(0);
    delete el("working").dataset.stale;
    el("current-path").textContent = "";
    el("recent-item").hidden = true;
    delete el("working").dataset.cancelling;
    delete el("working").dataset.paused;
    el("pause").disabled = false;
    el("pause").textContent = "Pause scan";
    if (reveal) {
      returnToHistory = false;
      showScreen("working");
    }
    const start = performance.now();
    const tick = () => {
      const seconds = Math.floor((performance.now() - start) / 1000);
      el("elapsed").textContent = elapsedText(seconds);
      if (lastProgressTime !== null && !el("working").dataset.cancelling && !el("working").dataset.paused) {
        const since = Math.floor((performance.now() - lastProgressTime) / 1000);
        if (since >= 10) {
          el("working").dataset.stale = "true";
          el("scan-rate").hidden = true;
          el("estimate").textContent = "";
          el("stage-note").hidden = false;
          el("stage-note").textContent = "Last file update " + since + "s ago. Large items can take longer to inspect.";
        }
      }
    };
    scanClock = tick;
    syncClocks();
  }
  if (el("working").dataset.cancelling) return;
  if (phase==="loading") {
    lastProgressTime=null;
    el("scan-rate").hidden=true;
    el("estimate").textContent="";
    showInFlight(0);
  }
  el("working").dataset.phase = phase;
  el("pause").hidden = phase !== "scanning";
  if (scanScope) el("work-scope").textContent = automaticScan ? "New downloads" : scopes[scanScope][0];
  const [title, message] = phases[phase];
  el("work-title").textContent = title;
  if (entering && !el("working").hidden) el("work-title").focus();
  refreshControls();
  el("announce").textContent = title;
  el("work-message").textContent = message;
  const steps = [...document.querySelectorAll(".stages [data-phase]")];
  const current = steps.findIndex(step => step.dataset.phase === phase);
  steps.forEach((step, index) => {
    step.classList.toggle("complete", index < current);
    if (index === current) step.setAttribute("aria-current", "step");
    else step.removeAttribute("aria-current");
  });
  el("stage-note").hidden = false;
  el("stage-note").textContent = {
    starting: "Waiting for the local worker.",
    waiting: "You can continue using the workspace while this scan waits.",
    updating: "Files will be inspected after the official definitions are verified.",
    loading: "Loading the verified definitions into ClamAV.",
    scanning: "Waiting for the first file update."
  }[phase];
  if (phase === "scanning" && !el("counts").children.length) stats(el("counts"), {});
}
function duration(seconds) {
  if (seconds < 1) return "under 1 sec";
  if (seconds < 60) return Math.floor(seconds) + " sec";
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return minutes + " min";
  return Math.floor(minutes / 60) + " hr" + (minutes % 60 ? " " + minutes % 60 + " min" : "");
}
// One light per outstanding file in the worker's most recent progress event.
// The worker caps parallel inspections at eight, independent of total scan size.
function showInFlight(count, bytes) {
  const lights = el("file-lights").children;
  for (let i = 0; i < lights.length; i++) lights[i].classList.toggle("active", i < count);
  const size = bytes >= 1024 * 1024 ? " (" + sizeText(bytes) + ")" : "";
  const label = count ? count + (count === 1 ? " file" : " files") + " in progress" + size : "";
  if (el("in-flight").textContent !== label) el("in-flight").textContent = label;
}
function showPerformance(e) {
  if (!e.workers) return;
  showInFlight(e.inFlight, e.inFlightBytes);
  const speed = e.seconds >= 1 && e.checked ? e.checked / e.seconds : 0;
  const rate = el("scan-rate");
  rate.hidden = false;
  rate.textContent = speed ? (speed < 0.1 ? "<0.1" : speed.toLocaleString(undefined,{maximumFractionDigits:1})) + " files/sec" : "Inspecting files";
  if (speed && e.bytes > 0) rate.textContent += " · " + sizeText(Math.round(e.bytes / e.seconds)) + "/sec";
  el("workload").hidden = false;
  const details = [sizeText(e.bytes) + " checked"];
  details.push("Up to " + e.workers + " at once");
  if (e.reused) details.push(e.reused.toLocaleString() + " reverified");
  el("scan-speed").textContent = details.join(" · ");
  const estimate = el("estimate");
  estimate.textContent = "";
  // An early run of tiny files can make a count-only estimate wildly optimistic.
  // Only estimate comparable scopes when progress by bytes and files agrees.
  if (["custom", "recent"].includes(scanScopeInFlight) || e.seconds < 10 || e.checked < 30) return;
  const last = reports.find(r => r.scope === scanScopeInFlight && r.state === "finished" && r.checked);
  if (!last?.checkedBytes || !e.bytes) return;
  const files = (e.checked + e.skipped) / (last.checked + last.skipped);
  const bytes = e.bytes / last.checkedBytes;
  if (Math.max(files, bytes) >= 1 || Math.max(files, bytes) > 1.5 * Math.min(files, bytes)) return;
  const remaining = e.seconds * (1 / Math.min(files, bytes) - 1);
  estimate.textContent = "About " + duration(remaining) + " left · based on last scan";
}
function stamp(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Time unavailable" : date.toLocaleString(undefined, {dateStyle: "medium", timeStyle: "short"});
}
function retryAdvice(failure) {
  const retry = Date.parse(failure.retry_after);
  if (Number.isFinite(retry)) {
    return retry > Date.now() ? "Retry after " + stamp(retry) + "." : "The reported cooldown has ended. You can retry now.";
  }
  if (/cool.?down|rate.limit|429/i.test(failure.message)) return "The update service is limiting requests. Wait before retrying. Check the error details for a retry time.";
  if (/could not resolve|network|timed? ?out|couldn.?t connect|failed to connect|connection refused|name resolution/i.test(failure.message))
    return "We couldn’t reach the update server. Check your internet connection, then try again.";
  if (/no space left|disk full/i.test(failure.message)) return "Free up some space on this Mac, then try again.";
  return "Try again. If the update still fails, check Threat definitions on the Scanner screen.";
}
function renderHealth(health,build) {
  const detail = el("health-detail");
  detail.replaceChildren();
  const advice = el("refresh-advice");
  advice.textContent = health?.failure ? retryAdvice(health.failure) : "";
  advice.hidden = !health?.failure;
  if (build?.number) {
    const arch=build.arch==="arm64" ? "Apple silicon" : build.arch==="x86_64" ? "Intel" : "";
    detail.append(node("p",["Build "+build.number,arch,build.developerID ?
      "Developer ID signing" : "Manual app updates"].filter(Boolean).join(" · "),"meta"));
  }
  if (!health) {
    el("health-status").textContent = "Status unavailable";
    detail.append(node("p", "The app could not read local definition information. A scan will run a fresh check."));
    return;
  }
  const checked = health.success?.checked;
  if (health.failure || (checked && !health.missing?.length)) {
    feedStatus.set("definitionRefresh",health.failure ? "retry" : "current");
    displayRefreshStatus();
  }
  el("health-status").textContent = health.failure ? "Last update failed" : health.missing?.length && checked ? "Missing definitions" : checked
    ? "Last verified " + stamp(checked) : "Checked before your first scan";
  const facts = node("dl", "");
  for (const [label, value] of [
    ["Last verified", checked ? stamp(checked) : "No successful check recorded"],
    ["Local daily version", health.daily?.version || "Unavailable"],
    ["Main and bytecode versions", [health.success?.versions?.main || "—", health.success?.versions?.bytecode || "—"].join(" · ")],
    ["Published by ClamAV", health.daily?.published ? stamp(health.daily.published) : "Unavailable"],
    ["Update source", "database.clamav.net"]
  ]) facts.append(node("dt", label), node("dd", value));
  detail.append(facts, node("p", "FreshClam checks all three databases before every scan. Once installed, they also refresh every six hours while the app is running."));
  if (health.missing?.length) detail.append(node("p", "Missing local databases: " + health.missing.join(", ") + "."));
  if (health.failure) {
    const title = health.failure.at ? "Update failed " + stamp(health.failure.at) : "Update failed";
    detail.append(node("strong", title), node("p", health.failure.message));
  }
}
const completedDispositions = new Set(["quarantined","trashed","uninstalled","deleted"]);
function pendingFindings(r) {
  if (!r.detections) return 0;
  if (r.actionHistoryUnavailable) return r.detections;
  const handled = Object.entries(r.actions || {}).filter(([index, action]) =>
    /^(0|[1-9]\d*)$/.test(index) && Number(index) < r.detections && completedDispositions.has(action));
  return r.detections - handled.length;
}
function needsReview(r) { return pendingFindings(r) > 0; }
function partial(r) { return r.state !== "finished" || Boolean(r.skipped) || !r.checked; }
function outcome(r) {
  if (needsReview(r)) return "detected";
  if (partial(r)) return r.state === "cancelled" ? "neutral" : "partial";
  return r.detections ? "handled" : "clear";
}
function scopeLabel(r) {
  const label = scopes[r.scope]?.[0] || "Scan";
  if (r.scope !== "custom") return label;
  const first = r.first || r.roots?.[0]?.split("/").pop();
  const count = r.count || r.roots?.length;
  const origin = r.beforeOpening ? "Before opening · " : r.priority ? "Priority download · " : r.automatic ? "Downloads · " : "";
  return origin + (first ? first + (count > 1 ? " + " + (count-1) + " more" : "") : label);
}
function headline(r) {
  const hits = r.detections === 1 ? "1 detection" : r.detections + " detections";
  if (r.definition_failure && !r.detections) return "Update unavailable";
  if (r.state === "failed" || r.state === "cancelled") {
    const state = r.state === "failed" ? "Scan stopped" : "Scan cancelled";
    return r.detections ? state + " · " + hits : state;
  }
  const skipped = r.skipped ? r.skipped.toLocaleString() + " unchecked" : "";
  if (r.detections && !needsReview(r)) {
    const isolated = Object.values(r.actions).filter(v => v === "quarantined").length;
    if (skipped) return skipped + " · " + r.detections.toLocaleString() +
      (isolated === r.detections ? " quarantined" : " handled");
    if (isolated === r.detections) return isolated === 1 ? "File quarantined" : isolated + " files quarantined";
    return r.detections === 1 ? "Detection handled" : "Detections handled";
  }
  if (r.detections) {
    const pending = pendingFindings(r);
    const label = pending === 1 ? "1 file needs review" : pending.toLocaleString() + " files need review";
    return skipped ? label + " · " + skipped : label;
  }
  if (!r.checked) return "No files checked";
  if (r.skipped) return r.skipped.toLocaleString() + (r.skipped === 1 ? " item unchecked" : " items unchecked");
  return "No threats detected";
}
function setHistory(list, incomplete = false) {
  historyIncomplete = incomplete;
  const rows = list.filter(r => r && r.id && Object.hasOwn(scopes,r.scope));
  for (const r of rows) {
    if (backgroundReports.has(r.id)) backgroundReports.set(r.id,r);
  }
  reports = rows.filter(r => !r.older || needsReview(r));
  const recent = historyItems()[0];
  el("last").textContent = recent ? headline(recent) + " · " + stamp(recent.finished) :
    incomplete ? "History unavailable" : "No scans yet";
  if (!el("history").hidden) renderHistory();
  refreshActivity();
}
function historyItems() {
  const items = new Map(unsavedReports);
  for (const r of backgroundReports.values()) items.set(r.id, r);
  for (const r of reports) items.set(r.id, r);
  return [...items.values()].sort((a,b) => Date.parse(b.finished) - Date.parse(a.finished));
}
function stats(container, r) {
  for (const [key, one, many] of [["checked","file checked","files checked"],["detections","detection","detections"],["skipped","skipped item","skipped items"]]) {
    let metric = container.querySelector('[data-metric="' + key + '"]');
    if (!metric) {
      metric = node("div", "", "metric");
      metric.dataset.metric = key;
      metric.append(node("strong", ""), document.createTextNode(" "), node("span", ""));
      container.append(metric);
    }
    const count = r[key] || 0;
    const handled = key === "detections" && count && container.id === "result-counts" && !needsReview(r);
    const value = count.toLocaleString(), label = (handled ? "original " : "") + (count === 1 ? one : many);
    if (metric.firstChild.textContent !== value) metric.firstChild.textContent = value;
    if (metric.lastChild.textContent !== label) metric.lastChild.textContent = label;
    metric.classList.toggle("attention", count > 0 && key !== "checked" && !handled);
  }
}
function openReport(r) {
  returnToHistory = true;
  if (r.saved === false) showResult(r);
  else send("report", {id:r.id});
}
function showHistory(filter = "all") {
  historyFilter = typeof filter === "string" ? filter : "all";
  showScreen("history");
  renderHistory();
  el("history-title").focus();
  send("history");
}
el("review-prompt").onclick = () => showHistory(historyItems().some(needsReview) ? "review" : "all");
for (const button of el("history-filters").children) {
  button.onclick = () => { historyFilter = button.dataset.filter; renderHistory(); };
}
function renderHistory() {
  const list = el("history-list");
  const all = historyItems();
  const filters = {all, review:all.filter(needsReview), partial:all.filter(partial)};
  const labels = {all:"All scans",review:"Needs review",partial:"Incomplete"};
  el("history-filters").hidden = !all.length;
  for (const button of el("history-filters").children) {
    const key = button.dataset.filter;
    button.setAttribute("aria-pressed", String(key === historyFilter));
    button.textContent = labels[key] + " · " + filters[key].length;
  }
  el("history-caption").hidden = !all.length && !historyIncomplete;
  el("history-caption").textContent = historyIncomplete
    ? "Some saved reports couldn’t be read. Reopen Scan history to try again."
    : "Shows the last 30 saved scans and older reports with unresolved findings. Restored files need review again.";
  const selected = filters[historyFilter];
  const focused = document.activeElement?.dataset.reportId;
  list.replaceChildren();
  if (!all.length) {
    list.append(node("strong", historyIncomplete ? "History unavailable" : "No scans yet"), node("p", "Completed, stopped, and cancelled scans appear here.", "meta"),
      control("Choose a scan", openScanner));
  } else if (!selected.length) {
    list.append(node("strong",historyFilter === "review" ? "No detections need review in these reports." : "No incomplete scans here."));
  }
  for (const r of selected) {
    const b = node("button", "", "history-row");
    b.dataset.reportId = r.id;
    const state = outcome(r);
    const mark = node("span", {neutral:"–",partial:"!",detected:"!",handled:"✓",clear:""}[state], "mark");
    mark.dataset.outcome = state;
    mark.setAttribute("aria-hidden","true");
    const name = node("span","","history-description");
    name.append(node("strong",scopeLabel(r)),node("small",stamp(r.finished) + (r.saved === false ? " · Unsaved" : "")));
    const result = node("span","","history-outcome");
    result.dataset.outcome = state;
    const counts = [(r.checked || 0).toLocaleString() + " checked"];
    if (r.skipped && (r.state !== "finished" || !r.checked)) counts.push(r.skipped.toLocaleString() + " skipped");
    if (needsReview(r) && r.state !== "finished") counts.push(pendingFindings(r) + " to review");
    result.append(node("strong",headline(r)),node("small",counts.join(" · ")));
    b.append(mark,name,result,node("span","›","chevron"));
    b.onclick = () => openReport(r);
    list.append(b);
    if (focused === r.id) b.focus({preventScroll:true});
  }
}
let visibleReport;
let findingPage = 0;
const findingsPerPage = 25;
const dispositions = {quarantined:"Quarantined", restored:"Restored", deleted:"Deleted from quarantine",
  trashed:"Moved to Trash", uninstalled:"App moved to Trash", review:"Check action in Quarantine"};

function renderFindings(container, report) {
  const {findings:entries, detections:total} = report;
  if (!total) return;
  const heading = node("h2", needsReview(report) ? "Flagged files" : "Handled files");
  heading.tabIndex = -1;
  const toolbar = node("div", "", "finding-tools");
  toolbar.append(heading);
  container.append(toolbar);
  // Keep the original order and indices. Native actions use the report index as part of their identity.
  const pending = entries.findIndex((_, i) => report.actionHistoryUnavailable || !completedDispositions.has(report.actions?.[i]));
  function focusPending() {
    const page = Math.floor(pending / findingsPerPage);
    if (findingPage !== page) {
      navigate(page);
      refreshControls();
    }
    const card = list.children[pending % findingsPerPage];
    card.focus({preventScroll:true});
    card.scrollIntoView({block:"center"});
  }
  if (pending > 0 || (pending === 0 && entries.length > findingsPerPage)) {
    toolbar.append(control("First file to review", focusPending, "text-button"));
  }
  if (total > entries.length) {
    container.append(node("p", "This older report saved details for " + entries.length + " of " + total +
      " detections. Scan the same locations again to review any remaining matches.", "report-warning"));
  }
  const last = Math.max(0, Math.ceil(entries.length / findingsPerPage) - 1);
  findingPage = Math.min(findingPage, last);
  const list = node("div", "", "finding-list");
  const pages = [];
  function navigate(page) {
    findingPage = Math.max(0, Math.min(last, page));
    const start = findingPage * findingsPerPage;
    const end = Math.min(start + findingsPerPage, entries.length);
    list.replaceChildren();
    for (let index = start; index < end; index++) {
      list.append(findingRow(entries[index], index, report));
    }
    for (const {prev,range,next} of pages) {
      prev.disabled = findingPage === 0;
      next.disabled = findingPage === last;
      range.value = String(findingPage);
    }
  }
  function pagination() {
    const bar = node("div", "", "finding-pages");
    const change = page => {
      navigate(page);
      refreshControls();
      heading.focus({preventScroll:true});
      heading.scrollIntoView({block:"start"});
    };
    const prev = control("Previous", () => change(findingPage - 1));
    const next = control("Next", () => change(findingPage + 1));
    const range = document.createElement("select");
    range.setAttribute("aria-label", "Detections to display");
    for (let page = 0; page <= last; page++) {
      const start = page * findingsPerPage;
      const end = Math.min(entries.length, start + findingsPerPage);
      range.add(new Option((start + 1) + "–" + end + " of " + entries.length, String(page)));
    }
    range.onchange = () => change(Number(range.value));
    bar.append(prev, range, next);
    pages.push({prev,range,next});
    return bar;
  }
  if (last) container.append(pagination());
  container.append(list);
  if (last) container.append(pagination());
  navigate(findingPage);
  return pending >= 0 ? focusPending : null;
}
function findingRow(item, index, report) {
  const saved = report.saved !== false;
  const status = saved && !report.actionHistoryUnavailable && report.actions?.[index];
  const inApp = /\.app\//i.test(item.path);
  const hasIdentity = item.identity && item.parent;
  const row = node("article", "", "detail");
  row.tabIndex = -1;
  row.classList.toggle("handled", completedDispositions.has(status));
  const title = node("div", "", "file-heading");
  const name = node("strong", item.path.split("/").pop());
  name.dir = "auto";
  const label = !saved ? "Unsaved" : report.actionHistoryUnavailable ? "Action history unavailable" :
    dispositions[status] || (report.action_tracking ? "Needs review" : "No recorded action");
  title.append(name, node("span", label, "finding-status"));
  const path = node("div", item.path, "detail-path");
  path.dir = "auto";
  row.append(title, path);

  let advice = inApp ? "The match is inside an app. Review the whole app before removing it."
    : "We recommend quarantine if you don’t recognize this file. It stays isolated and you can restore it later.";
  if (!hasIdentity) advice = "Scan the file again to confirm its identity before removing it.";
  if (!saved) advice = "Keep this file closed. Scan it again to enable file actions.";
  else if (report.actionHistoryUnavailable) advice = "Check Quarantine and scan the original location again before taking action.";
  else if (status === "review") advice = "Check Quarantine to see what happened, then rescan the original location.";
  else if (status === "restored") advice = "This file is back in its original location. Scan it again before opening it.";
  else if (status === "quarantined") advice = "This file is isolated. Leave it in Quarantine unless you’ve verified it’s safe.";
  else if (status) advice = "This is the original scan result. The action is recorded above.";
  if (/\beicar\b/i.test(item.reason)) advice = "This match is for the EICAR antivirus test signature. " + advice;
  if (item.reason?.startsWith("AI skill ·")) advice = "If you already installed this skill, stop tasks using it and open AI security. " + advice;
  row.append(node("p", advice, "finding-advice"));

  if (saved) {
    const ref = {source:"finding", id:report.id, index};
    const actions = node("div", "", "row-actions");
    const rescan = () => control("Select for rescan", () => send("selectFinding", {id:report.id,index}), "secondary scan-selection");
    const vault = () => control("Open Quarantine", () => goCare("vault"));
    const reveal = () => control("Show in Finder", () => send("reveal", {id:report.id,index}), "text-button");
    if (status === "quarantined" || status === "review") {
      actions.append(vault());
      if (status === "review") actions.append(rescan());
    } else if (status === "restored") {
      actions.append(rescan(), reveal());
    } else if (!status) {
      if (report.actionHistoryUnavailable) actions.append(vault(), rescan());
      else if (hasIdentity) {
        const primary = inApp ? careAction("Review app removal", ref, "uninstall", item.path)
          : careAction("Quarantine", ref, "quarantine", item.path);
        if (primary.tagName === "BUTTON") primary.classList.replace("text-button", "primary");
        actions.append(primary);
      }
      actions.append(reveal());
      if (hasIdentity && !inApp && !report.actionHistoryUnavailable)
        actions.append(careAction("Move to Trash", ref, "trash", item.path));
    }
    if (actions.children.length) row.append(actions);
  }
  const signature = node("details", "", "signature");
  signature.append(node("summary", "Detection details"), node("p", "ClamAV · " + item.reason, "meta"));
  row.append(signature);
  return row;
}
const coverageGroups = {
  folder_access: ["Folders with restricted access", "macOS blocked access. Files inside weren’t counted. Only grant access if you want to include these folders, then select them for a new scan.", true],
  access: ["Items with restricted access", "Check the item’s read permissions, then retry.", true],
  encrypted: ["Encrypted content", "ClamAV could not inspect the protected contents. If you already have a trusted decrypted copy, choose that copy for a new scan."],
  cloud: ["Cloud-only content", "To include this file, download a local copy from its provider without opening it, then scan it again.", true],
  changed: ["Changed during the scan", "Retry when the item has finished changing. Choose its new location if it has moved.", true],
  missing: ["Missing items", "Choose the item’s current location in Files & folders."],
  oversized: ["Files over the size limit", "These items exceeded the file limit for this scan. The current limit is 1 GiB.", true],
  engine_limit: ["Inspection limits reached", "Size, expansion, time, or nesting limits prevented complete inspection."],
  special: ["Special files", "Sockets, devices, and other special files are outside file-scan coverage."],
  excluded: ["Scanner data", "The app excludes its own working files and quarantine."],
  read_error: ["Read errors", "Check that the disk is connected and the item is readable, then retry.", true],
  engine_error: ["Other inspection errors", "Review the engine message for each item. You can select the item for another scan.", true]
};
function coverageDetails(box, r) {
  if (!r.skipped) return;
  const heading = node("h2", "What couldn’t be checked");
  heading.tabIndex = -1;
  box.append(heading);
  if (!Object.keys(r.coverage || {}).length) {
    for (const item of r.issues) {
      const row = node("div", "", "detail");
      row.append(node("strong", item.reason), node("div", item.path));
      box.append(row);
    }
    if (r.issues.length < r.skipped) box.append(node("p", "Showing " + r.issues.length + " of " + r.skipped + " items.", "meta"));
    return heading;
  }
  for (const [key, total] of Object.entries(r.coverage).sort((a, b) => b[1] - a[1])) {
    const [title, advice, retryable] = coverageGroups[key] || ["Other items", "Review the details below."];
    const group = node("details", "", "coverage-group");
    group.dataset.category = key;
    group.append(node("summary", title + " · " + total.toLocaleString()), node("p", advice, "meta"));
    if (key === "folder_access") group.append(control("Open privacy settings", () => requestCare("open",{destination:"privacy"}), "text-button"));
    let shown = 0;
    r.issues.forEach((item, index) => {
      if (item.category !== key) return;
      shown++;
      const row = node("div", "", "detail");
      row.append(node("strong", item.path), node("div", item.reason));
      if (retryable && r.saved !== false) {
        const button = node("button", "Select for rescan", "text-button scan-selection");
        button.onclick = () => send("selectIssue", {id: r.id, index});
        row.append(button);
      }
      group.append(row);
    });
    if (shown < total) group.append(node("p", "Showing " + shown + " of " + total.toLocaleString() + " items.", "meta"));
    box.append(group);
  }
  return heading;
}
function addRetryControls(box, report) {
  const failure = report.definition_failure;
  const due = Date.parse(failure.retry_after);
  box.append(node("p", retryAdvice(failure), "meta"));
  if (report.automatic) {
    box.append(node("p", "See New downloads on the Scanner screen for automatic retries.", "meta"));
  }
  if (report.saved === false) return;
  const restart = () => {
    if (!el("results").hidden && visibleReport?.id === report.id) {
      repeatScan(report);
    }
  };
  if (!Number.isFinite(due) || due <= Date.now()) {
    box.append(control("Retry this scan", restart, "secondary scan-selection"));
    return;
  }
  function waitForRetry() {
    const remaining = due - Date.now();
    if (remaining > 0) retryTimer = window.setTimeout(waitForRetry, Math.min(remaining, 60000));
    else if (report.automatic) box.append(control("Retry this scan", restart, "secondary scan-selection"));
    else restart();
  }
  // Only the monitor may automatically resubmit a Downloads check.
  if (report.automatic) { waitForRetry(); return; }
  const message = node("p", "", "meta");
  message.setAttribute("role", "status");
  let armed = false;
  const button = control("Retry automatically", () => {
    armed = !armed;
    window.clearTimeout(retryTimer);
    button.textContent = armed ? "Cancel automatic retry" : "Retry automatically";
    message.textContent = armed ? "Keep this result open. The same scan will retry at " + stamp(due) + "." : "";
    if (armed) waitForRetry();
  });
  button.classList.add("scan-selection");
  box.append(button, message);
}
function repeatScan(report) {
  if (scanSubmitting || !send("retryReport", {id:report.id})) return;
  scanSubmitting = true;
  refreshControls();
}
function resultAdvice(r) {
  const advice = [];
  if (needsReview(r)) {
    if (r.actionHistoryUnavailable) advice.push("We couldn’t verify earlier actions. Check Quarantine before scanning these files again.");
    else if (r.detections === 1 && /\beicar\b/i.test(r.findings?.[0]?.reason))
      advice.push("This file matched the EICAR antivirus test signature. Keep it closed while you review it.");
    else if (r.findings?.some(item=>item.reason?.startsWith("AI skill ·"))) {
      advice.push(r.detections===1 && r.findings[0].reason.includes("ZIP") ?
        "This ZIP appeared in a reported skills.sh campaign. Keep it closed and verify its source." :
        "The scan found a match linked to the skills.sh attack. Keep flagged files closed and review them.");
    }
    else advice.push(r.detections === 1 ? "This file matched a known threat pattern. Keep it closed." :
      "The flagged files matched known threat patterns. Keep them closed.");
  } else if (r.detections) {
    if (!r.skipped) advice.push("No flagged files are left to review.");
  } else if (r.definition_failure) {
    advice.push("We couldn’t verify the latest threat definitions. No files were checked.");
  } else if (r.state === "finished" && !r.checked && !r.skipped) {
    advice.push("There were no files to check here. Choose a different file or folder to scan.");
  } else if (r.state === "finished" && r.checked) {
    advice.push(r.skipped || r.saved === false ? "ClamAV found no known threats in the files it checked."
      : "ClamAV found no matches in the files it checked. No action is needed.");
  }
  if (r.skipped) advice.push("Review what the scan missed.");
  if (!r.definition_failure && r.state !== "finished") {
    advice.push((r.checked ? "Only part of the scan finished." : "The scan ended before any files were checked.") +
      (r.beforeOpening ? " Choose the file again to retry." : " Run the scan again to finish checking."));
  }
  return advice.join(" ");
}
function showResult(r) {
  backgroundReports.delete(r.id);
  if (visibleReport?.id !== r.id) findingPage = 0;
  visibleReport = r;
  showScreen("results");
  el("back-results").textContent = returnToHistory ? "Back to history" : "Back to scan";
  el("result-title").textContent = headline(r);
  const state = outcome(r);
  el("outcome-mark").dataset.outcome = state;
  el("report-card").dataset.outcome = state;
  const source = r.beforeOpening ? "Before opening" : r.priority ? "Priority download" :
    r.automatic ? "Automatic download check" : scopes[r.scope][0];
  el("result-context").textContent = source + " · " + stamp(r.finished);
  el("result-summary").textContent = resultAdvice(r);
  stats(el("result-counts"), r);
  const actions = el("report-actions");
  actions.replaceChildren();
  const box = el("details");
  box.replaceChildren();
  if (r.message && !r.definition_failure && r.message !== "Scan cancelled.") box.append(node("p", r.message, "report-warning"));
  if (r.notice) box.append(node("p", r.notice, "report-warning"));
  if (r.health_notice) box.append(node("p", r.health_notice, "report-warning"));
  const summary = [];
  if (r.scope === "recent" && r.since) {
    summary.push("Recent scan covers startup locations and files added or changed in Downloads since " + stamp(r.since) + ".");
    if (r.olderDownloads) summary.push(r.olderDownloads.toLocaleString() +
      (r.olderDownloads === 1 ? " older file was" : " older files were") + " outside this scan. Use Quick scan to include them.");
  }
  if (summary.length) box.append(node("p", summary.join(" "), "meta"));
  el("repeat").hidden = Boolean(r.definition_failure || r.beforeOpening) || r.saved === false;
  el("repeat").classList.toggle("quiet", Boolean(r.skipped || needsReview(r)));
  el("repeat").onclick = () => repeatScan(r);
  if (r.beforeOpening) {
    box.append(node("p","The selected file stayed closed. Check it again if it has changed.","meta"),
      control("Choose another file…",()=>{ openScanner(); if (!checkingOneFile) el("before-open").click(); },"secondary"));
    if (r.definition_failure) box.append(node("p",retryAdvice(r.definition_failure),"meta"));
  } else if (r.definition_failure) addRetryControls(box, r);
  // Keep actionable files ahead of gaps, and gaps ahead of completed actions.
  const pending = needsReview(r);
  const coverage = node("div", "", "coverage-list");
  const heading = coverageDetails(coverage, r);
  if (heading && !pending) box.append(coverage);
  const focusFile = renderFindings(box, r);
  if (focusFile) actions.append(control(pendingFindings(r) === 1 ? "Review flagged file" : "Review first flagged file", focusFile, "care-primary jump-file"));
  if (heading) {
    if (pending) box.append(coverage);
    const label = "Review " + r.skipped.toLocaleString() + (r.skipped === 1 ? " skipped item" : " skipped items");
    actions.append(control(label, () => {
      const group = coverage.querySelector('[data-category="folder_access"]') || coverage.querySelector("details");
      if (group) group.open = true;
      const target = group?.querySelector("summary") || heading;
      target.focus({preventScroll:true});
      target.scrollIntoView({block:"start"});
    }, focusFile ? "text-button" : "care-primary"));
  }
  if (r.links) box.append(node("p", r.links + (r.links === 1 ? " symbolic link excluded." : " symbolic links excluded."), "meta"));
  const technical = node("details", "", "scan-details");
  const techSummary=node("summary", "Scan details");
  const diagnostics=[];
  if (r.definitions?.versions?.daily) diagnostics.push("Daily "+r.definitions.versions.daily);
  if (r.timing?.workers) diagnostics.push(r.timing.workers+(r.timing.workers===1 ? " worker" : " workers"));
  if (r.timing?.reused) diagnostics.push(r.timing.reused.toLocaleString()+" reverified");
  if (diagnostics.length) techSummary.append(node("span"," · "+diagnostics.join(" · "),"expert-stats"));
  technical.append(techSummary);
  box.append(technical);
  addScanDetails(technical, r);
  if (combinedReportID && combinedReportID === r.id) box.append(control("View Mac care review",()=>goCare(),"secondary"));
  refreshControls();
  paintFeedback();
  el("result-title").focus();
}
function addScanDetails(box, r) {
  if (r.definition_failure) {
    for (const message of new Set([r.definition_failure.message, r.message])) {
      if (message) box.append(node("p", message, "report-warning"));
    }
  }
  if (r.timing) {
    const t = r.timing;
    box.append(node("p", sizeText(t.bytes) + " checked · " + duration(t.seconds) + " inspecting files · Up to " + t.workers + " at once", "meta"));
    if (Number.isFinite(t.load)) {
      const elapsed=seconds=>seconds<1 ? Math.round(seconds*1000)+" ms" : seconds.toFixed(1)+" s";
      const phases=["Definitions "+elapsed(t.update), r.no_reload ? "No engine reload needed" :
        "Engine "+elapsed(t.load+(t.deferredLoad || 0))];
      if (t.wait>=0.1) phases.unshift("Waiting "+elapsed(t.wait));
      if (Number.isFinite(t.firstResult)) phases.push("First result "+elapsed(t.wait+t.update+t.load+(t.beforeFirst || 0)+t.firstResult));
      box.append(node("p", phases.join(" · "), "meta"));
    }
    if (t.reused) box.append(node("p", t.reused.toLocaleString() + " unchanged files matched a previously clean SHA-256 digest with the same engine and definitions. Use Files & folders for a fresh inspection.", "meta"));
    if (t.slowest?.length) {
      const slow = node("details","","coverage-group");
      slow.append(node("summary","Longest inspections"));
      for (const item of t.slowest) slow.append(node("p",item.name + " · " + sizeText(item.bytes) + " · " + duration(item.seconds),"meta"));
      box.append(slow);
    }
  }
  if (r.scope === "full") box.append(node("p", "Coverage includes accessible files on the startup System and Data volumes. Other mounts and scanner working directories are excluded.", "meta"));
  const roots = node("div", "");
  box.append(roots);
  showPaths(roots, r.roots, path => node("div", path, "path-detail detail"));
  if (r.definitions) box.append(node("p", "Definitions checked " + stamp(r.definitions.checked) +
    " · Daily database " + r.definitions.versions.daily +
    (r.definitions.published ? " · Published " + stamp(r.definitions.published) : ""), "meta"));
}
function applyScannerEvent(event) {
  if (event.event.startsWith("care")) { receiveCare(event); return; }
  switch (event.event) {
    case "schedule": updateSchedule(event); break;
    case "loginStatus":
      setAutomaticControl("open-at-login",event.enabled || event.approval);
      el("login-description").textContent=event.approval ? "Allow Mac Scanner in System Settings → Login Items." :
        "Start Mac Scanner and resume enabled checks when you sign in.";
      if (event.approval) el("open-at-login").textContent="Pending";
      break;
    case "monitorPage":
      if (event.page==="definitions") manageChecks("refresh-protection");
      if (event.page==="history") showHistory();
      if (event.page==="skills" || event.page==="startup") goCare(event.page);
      if (event.page==="downloads") {
        showScreen("home");
        el("watch-downloads").focus();
        el("automatic-scans").scrollIntoView({block:"nearest"});
      }
      break;
    case "downloadStatus": updateDownloads(event); break;
    case "appUpdateStatus": showAppUpdates(event); break;
    case "enginePolicy": setAutomaticControl("keep-ready",event.enabled); break;
    case "definitionHealth": renderHealth(event.value,event.build); break;
    case "history": setHistory(event.items, event.incomplete); break;
    case "selection":
      if (el("home").hidden) { returnToHistory = false; showScreen("home"); }
      selection = event.items;
      moreSelectedPaths?.remove();
      moreSelectedPaths = showPaths(el("selected-paths"), selection, path => node("li", path));
      el("selection-count").textContent = selection.length === 1 ? "1 item selected" : selection.length + " items selected";
      el("selection-details").open = selection.length === 1;
      chooseScope("custom");
      el("start").focus();
      break;
    case "scanQueue":
      scanQueue = event.items;
      if (scanSubmitting) {
        el("announce").textContent = "Scan added to the queue.";
        el("activity").open = true;
      }
      scanSubmitting = false;
      refreshControls();
      break;
    case "scanStarted":
      scanID = event.id;
      scanScopeInFlight = event.scope;
      automaticScan = event.automatic;
      scanFromReview = event.fromReview;
      scanSubmitting = false;
      showPhase("starting", event.scope, !event.queued && (!event.fromReview || (!el("care").hidden && careTab === "review")));
      break;
    case "phase":
      showPhase(event.phase, event.scope);
      break;
    case "scanPaused":
      if (!active || event.id !== scanID || el("working").dataset.cancelling) break;
      if (event.paused) {
        el("working").dataset.paused = "true";
        showInFlight(0);
      }
      else delete el("working").dataset.paused;
      el("pause").disabled = false;
      el("pause").textContent = event.paused ? "Resume scan" : "Pause scan";
      el("work-title").textContent = event.paused ? "Scan paused" : phases.scanning[0];
      el("scan-rate").hidden = true;
      el("estimate").textContent = "";
      el("work-message").textContent = event.paused ? "Resume to continue from this point. Queued scans will wait." : phases.scanning[1];
      el("stage-note").hidden = true;
      lastProgressTime = performance.now();
      el("announce").textContent = el("work-title").textContent;
      refreshActivity();
      break;
    case "progress":
      if (!active || el("working").dataset.cancelling) break;
      delete el("working").dataset.stale;
      lastProgressTime = performance.now();
      el("stage-note").hidden = true;
      stats(el("counts"), event);
      if (!el("working").dataset.paused) showPerformance(event);
      el("current-path").textContent = event.path;
      el("recent-item").hidden = !event.path;
      break;
    case "downloadReport": {
      const report=event.report;
      if (!report) break;
      if (report.saved===false) unsavedReports.set(report.id,report);
      backgroundReports.set(report.id,report);
      if (backgroundReports.size>30) backgroundReports.delete(backgroundReports.keys().next().value);
      el("announce").textContent="New downloads · "+headline(report);
      refreshControls();
      break;
    }
    case "savedReport": showResult(event.report); break;
    case "result": {
      const viewing = !el("working").hidden || !active;
      scanClock = null;
      syncClocks();
      active = false;
      if (event.report.saved === false) unsavedReports.set(event.report.id,event.report);
      if (scanFromReview) combinedReportID = event.report.id;
      scanFromReview = false;
      if (viewing) {
        returnToHistory = false;
        showResult(event.report);
        if (event.canReverify) el("result-summary").append(" Scan again while the app is open to recheck completed files faster if the definitions are unchanged.");
      }
      else {
        backgroundReports.set(event.report.id,event.report);
        if (backgroundReports.size > 30) backgroundReports.delete(backgroundReports.keys().next().value);
        el("announce").textContent = headline(event.report);
        refreshControls();
      }
      break;
    }
    case "scanError":
      scanClock = null;
      syncClocks();
      active = false;
      scanFromReview = false;
      scanSubmitting = false;
      if (!el("working").hidden) openScanner();
      refreshControls();
      error(event.message);
      break;
    case "error":
      scanSubmitting = false;
      refreshControls();
      error(event.message);
      break;
  }
}
document.querySelectorAll("[data-scope]").forEach(input => input.onchange = () => chooseScope(input.dataset.scope));
el("choose").onclick = () => send("choose");
el("definition-health").ontoggle = () => {
  if (el("definition-health").open && window.webkit?.messageHandlers?.scanner) send("definitionHealth");
};
el("start").onclick = () => {
  if (scanSubmitting) return;
  if (scope === "custom" && !selection.length) { send("choose"); return; }
  if (send("start", {scope})) { scanSubmitting = true; refreshControls(); }
};
el("another-scan").onclick = () => {
  showScreen("home");
  chooseScope(scope);
  el("start").focus();
};
el("pause").onclick = () => {
  const paused = !el("working").dataset.paused;
  if (!active || !send("pause", {id:scanID, paused})) return;
  el("pause").disabled = true;
  el("pause").textContent = paused ? "Pausing…" : "Resuming…";
  el("work-message").textContent = paused ? "Finishing files already in progress before pausing." : "Continuing from the last item.";
};
el("cancel").onclick = () => {
  if (send("cancel", {id:scanID})) {
    el("working").dataset.cancelling = "true";
    el("cancel").disabled = true;
    el("pause").hidden = true;
    el("cancel").textContent = "Cancelling…";
    el("scan-rate").hidden = true;
    el("estimate").textContent = "";
    refreshActivity();
    el("stage-note").hidden = true;
    el("work-title").textContent = "Cancelling scan";
    el("work-message").textContent = "Waiting for the scan worker to stop.";
    el("announce").textContent = "Cancelling scan";
  }
};
el("recent-scan").onclick = () => {
  const recent = historyItems()[0];
  if (recent) openReport(recent);
  else showHistory();
};
el("back-results").onclick = () => {
  if (returnToHistory) showHistory(historyFilter); else openScanner();
};
el("back-history").onclick = openScanner;
