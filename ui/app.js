"use strict";
const el = id => document.getElementById(id);
const scopes = {
  quick: ["Quick scan", "Check Downloads and common startup locations for known threats."],
  home: ["Home folder", "Check the files in your home folder, including documents, downloads, and apps."],
  custom: ["Custom scan", "Choose the files or folders you want to check."]
};
const phases = {
  updating: ["Updating definitions", "Checking ClamAV’s official databases. The first download can take a few minutes."],
  loading: ["Preparing the scanner", "The definition check passed. ClamAV is loading its detection engine."],
  scanning: ["Scanning your files", "You can keep using your Mac while the scan runs."]
};
let scope = "quick", selection = [], reports = [], active = false, returnToHistory = false;
function node(tag, text, cls) {
  const item = document.createElement(tag);
  item.textContent = text;
  if (cls) item.className = cls;
  return item;
}
function send(action, extra = {}) {
  const bridge = window.webkit?.messageHandlers?.scanner;
  if (!bridge) {
    error("Open Mac File Scanner from Applications to run a scan.");
    return false;
  }
  bridge.postMessage({action, ...extra});
  return true;
}
function error(message) {
  el("alert").textContent = message;
  el("alert").hidden = !message;
}
function showScreen(id) {
  for (const section of ["home", "working", "results", "history", "care"]) el(section).hidden = section !== id;
  el("show-history").hidden = !reports.length || id !== "home";
  el("show-care").hidden = id === "working" || id === "care";
  error("");
  window.scrollTo(0, 0);
}
function chooseScope(value) {
  scope = value;
  document.querySelectorAll("[data-scope]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.scope === scope)));
  const chosen = selection.length && scope === "custom";
  el("description").textContent = chosen ? selection.length === 1 ? selection[0] : selection.length + " items selected." : scopes[scope][1];
  el("choose").hidden = !chosen;
  el("choose").textContent = "Change selection…";
  el("start").textContent = scope === "custom" && !chosen ? "Choose items…" : "Start scan";
}
function stamp(value) {
  return new Date(value).toLocaleString(undefined, {dateStyle: "medium", timeStyle: "short"});
}
function headline(r) {
  const hits = r.detections === 1 ? "1 detection" : r.detections + " detections";
  if (r.state === "failed" || r.state === "cancelled") {
    const state = r.state === "failed" ? "Scan stopped" : "Scan cancelled";
    return r.detections ? state + " · " + hits : state;
  }
  if (r.detections) return r.detections === 1 ? "One detection" : hits;
  if (!r.checked) return "No files inspected";
  if (r.skipped) return "Some items need review";
  return "No threats detected";
}
function setHistory(list) {
  reports = list;
  const recent = reports[0];
  el("last").textContent = recent ? headline(recent) + " · " + stamp(recent.finished) : "No scans yet";
  el("show-history").hidden = !recent || el("home").hidden;
}
function stats(container, r) {
  container.replaceChildren(...[["checked","file checked","files checked"],["detections","detection","detections"],["skipped","skipped item","skipped items"]]
    .map(([key, one, many]) => node("span", (r[key] || 0).toLocaleString() + " " + (r[key] === 1 ? one : many))));
}
function showHistory() {
  showScreen("history");
  const list = el("history-list");
  list.replaceChildren();
  for (const r of reports) {
    const b = node("button", "", "history-row");
    b.append(node("strong", headline(r)), node("span", scopes[r.scope]?.[0] + " · " + stamp(r.finished)));
    b.onclick = () => { returnToHistory = true; send("report", {id:r.id}); };
    list.append(b);
  }
  el("history-title").focus();
}
function details(container, title, entries, total, reportID, reveal) {
  if (!total) return;
  container.append(node("h2", title));
  for (const [index, item] of entries.entries()) {
    const row = node("div", "", "detail");
    row.append(node("strong", item.reason), node("div", item.path));
    if (reveal) {
      const b = node("button", "Show in Finder", "text-button");
      b.onclick = () => send("reveal", {id: reportID, index});
      const actions = node("div", "", "row-actions");
      actions.append(b);
      const ref = {source:"finding", id:reportID, index};
      if (item.identity && item.parent) {
        if (/\.app\//i.test(item.path)) {
          actions.append(careAction("Review app removal", ref, "uninstall"));
        } else {
          actions.append(careAction("Quarantine", ref, "quarantine"), careAction("Move to Trash", ref, "trash"));
        }
      } else { actions.append(node("span","Rescan to enable safe removal.", "meta")); }
      row.append(actions);
    }
    container.append(row);
  }
  if (total > entries.length) container.append(node("p", "Showing the first " + entries.length + " of " + total + "."));
}
function showResult(r) {
  active = false;
  showScreen("results");
  el("back-results").textContent = returnToHistory ? "Back to history" : "Back to scan";
  el("result-title").textContent = headline(r);
  el("result-summary").textContent = r.message || (r.detections
    ? "Review the matches below. Leave flagged items closed while you investigate."
    : r.skipped ? "Review the items ClamAV could not fully inspect." : r.checked
      ? "ClamAV found no matches in the files it inspected." : "This selection contained no scannable files.");
  stats(el("result-counts"), r);
  const box = el("details");
  box.replaceChildren();
  if (r.notice) box.append(node("p", r.notice, "meta"));
  details(box, "Detected files", r.findings, r.detections, r.id, r.saved !== false);
  details(box, "Skipped or partly inspected", r.issues, r.skipped, r.id, false);
  if (r.links) box.append(node("p", r.links + (r.links === 1 ? " symbolic link excluded." : " symbolic links excluded."), "meta"));
  box.append(node("h2", "Scan details"), node("p", scopes[r.scope][0] + " · " + stamp(r.finished), "meta"));
  for (const path of r.roots) box.append(node("div", path, "path-detail detail"));
  if (r.definitions) box.append(node("p", "Definitions checked " + stamp(r.definitions.checked) +
    " · Daily database " + r.definitions.versions.daily, "meta"));
  if (combinedScanPending) {
    box.append(control("View Mac care review",()=>goCare(),"secondary"));
    combinedScanPending = false;
  }
  el("result-title").focus();
}
window.receiveScanner = function(event) {
  if (event.event.startsWith("care")) { receiveCare(event); return; }
  switch (event.event) {
    case "history": setHistory(event.items); break;
    case "selection": selection = event.items; chooseScope("custom"); break;
    case "phase":
      active = true;
      if (event.phase === "updating") { el("cancel").disabled = false; el("cancel").textContent = "Cancel scan"; }
      returnToHistory = false;
      showScreen("working");
      el("work-title").textContent = phases[event.phase][0];
      el("announce").textContent = phases[event.phase][0];
      el("work-message").textContent = phases[event.phase][1];
      el("counts").replaceChildren(); el("current-path").textContent = "";
      break;
    case "progress":
      stats(el("counts"), event);
      el("current-path").textContent = event.path;
      break;
    case "result": showResult(event.report); break;
    case "error":
      if (active) { active = false; showScreen("home"); }
      error(event.message);
      break;
  }
};
document.querySelectorAll("[data-scope]").forEach(b => b.onclick = () => chooseScope(b.dataset.scope));
el("choose").onclick = () => send("choose");
el("start").onclick = () => {
  if (active) return;
  if (scope === "custom" && !selection.length) { send("choose"); return; }
  if (send("start", {scope})) {
    active = true;
    el("cancel").disabled = false; el("cancel").textContent = "Cancel scan";
    window.receiveScanner({event:"phase", phase:"updating"});
    el("work-title").focus();
  }
};
el("cancel").onclick = () => {
  if (send("cancel")) { el("cancel").disabled = true; el("cancel").textContent = "Cancelling…"; }
};
el("show-history").onclick = showHistory;
el("back-results").onclick = () => {
  if (returnToHistory) showHistory(); else { showScreen("home"); el("start").focus(); }
};
el("back-history").onclick = () => { showScreen("home"); el("start").focus(); };
if (window.webkit?.messageHandlers?.scanner) send("ready");
