"use strict";
// Home is a projection of the native settings and the scanner's existing reports.
// A request never counts as confirmation, even when the user chose all checks.
const overview = {downloads:{}, login:{}, alerts:{}, app:{}, history:false};
const watchControls = {aiAudit:"simple-ai-watch",startupAudit:"simple-startup-watch"};
const pendingSetup = new Set();
const registrationFailures = new Set();
el("open-assistant-checks").onclick=openConnections;

function openOverview() {
  showScreen("overview");
  el("overview-title").focus({preventScroll:true});
}
function setMoreTools(expanded) {
  el("navigation").classList.toggle("show-all",expanded);
  el("more-tools").setAttribute("aria-expanded",String(expanded));
  el("more-tools").querySelector("span").textContent=expanded ? "Fewer tools" : "More tools";
}
el("more-tools").onclick=()=>setMoreTools(!el("navigation").classList.contains("show-all"));

function changeMode(advanced,remember=false) {
  if (remember && (document.body.dataset.mode==="advanced")===advanced) return;
  document.body.dataset.mode=advanced ? "advanced" : "simple";
  el("simple-mode").setAttribute("aria-pressed",String(!advanced));
  el("advanced-mode").setAttribute("aria-pressed",String(advanced));
  if (remember) send("interfaceMode",{advanced});
  // Do not interrupt a task, navigation from the menu bar, or a file selection.
  if (advanced && !el("overview").hidden) {
    showScreen("home");
  } else if (!advanced) {
    setMoreTools(!!document.querySelector("#maintenance [aria-current], #startup-nav[aria-current]"));
    if (!el("home").hidden && !selection.length && el("checked-download").hidden && !checkingOneFile) openOverview();
  }
}
el("simple-mode").onclick=()=>changeMode(false,true);
el("advanced-mode").onclick=()=>changeMode(true,true);

function manageChecks(id="settings-title") {
  showScreen("home");
  if (id==="refresh-protection") el("definition-health").open=true;
  const control=id==="refresh-protection" && el(id).disabled ? el("refresh-status") : el(id);
  (control.closest(".automatic-option") || control.closest("details") ||
    (id==="settings-title" ? el("settings-heading") : control)).scrollIntoView({block:"start"});
  control.focus({preventScroll:true});
}
function openSettings(destination) {
  requestCare("open",{destination});
}
for (const [id,destination] of [["downloads-help","downloads"],["daily-help","login"],
                                ["login-help","login"],["alerts-help","notifications"]]) {
  el(id).onclick=()=>openSettings(destination);
}
el("manage-checks").onclick=()=>manageChecks();
el("check-notice").onclick=openOverview;
for (const [link,target] of [["definitions","refresh-protection"],["engine","keep-ready"],
                             ["schedule","daily-quick"],["build","release-check"]]) {
  el("inspect-"+link).onclick=()=>manageChecks(target);
}
el("protection-alerts").onclick=()=>{
  if (send("protectionAlerts",{enabled:!overview.alerts.requested})) el("protection-alerts").disabled=true;
};
for (const [review,id] of Object.entries(watchControls)) {
  el(id).onclick=()=>{
    if (send("care",{op:"watchProtection",review,enabled:!securityChecks[review].enabled})) el(id).disabled=true;
  };
}

function quickScan() {
  if (active) { openScanner(); return; }
  if (scanSubmitting) return;
  if (send("start",{scope:"quick"})) {
    scanSubmitting=true;
    refreshControls();
    renderOverview();
  }
}
el("quick-now").onclick=quickScan;
el("pick-now").onclick=()=>send("choose");
el("full-options").onclick=()=>{
  showScreen("home");
  chooseScope("full");
  el("start").focus();
};

function settingsKnown() {
  return [overview.downloads.enabled,overview.login.enabled,schedule.enabled,overview.alerts.requested,
    overview.app.daily,...Object.keys(watchControls).map(op=>securityChecks[op].enabled)]
    .every(value=>typeof value==="boolean");
}
function recommendedSettings() {
  const {downloads,login,app}=overview;
  return [
    ["downloadStatus",downloads.enabled,"watchDownloads"],
    ["loginStatus",login.enabled || login.approval,"openAtLogin"],
    ["schedule",schedule.enabled || schedule.approval,"schedule"],
    ...Object.keys(watchControls).map(review=>[review,securityChecks[review].enabled,"care",{op:"watchProtection",review}]),
    ["appUpdateStatus",app.daily,"appUpdate",{op:"daily"}]
  ];
}
function showSetup() {
  if (!settingsKnown() || pendingSetup.size) return;
  el("alerts-choice").hidden=overview.alerts.requested;
  el("first-choice").hidden=active || scanSubmitting;
  el("guided-setup").showModal();
  el("setup-title").focus();
  el("guided-setup").scrollTop=0;
  el("guided-setup").querySelector(".setup-scroll").scrollTop=0;
}
el("setup-again").onclick=showSetup;
el("setup-cancel").onclick=()=>el("guided-setup").close();
el("setup-enable").onclick=()=>{
  if (!el("guided-setup").open || !settingsKnown() || pendingSetup.size) return;
  const actions=recommendedSettings();
  if (!el("alerts-choice").hidden && el("setup-alerts").checked)
    actions.push(["alertStatus",overview.alerts.requested,"protectionAlerts"]);
  const first=!el("first-choice").hidden && el("setup-scan").checked && !active && !scanSubmitting;
  el("guided-setup").close();
  openOverview();
  for (const [status,enabled,action,extra] of actions) {
    if (!enabled && send(action,{...extra,enabled:true})) pendingSetup.add(status);
  }
  renderOverview();
  if (first) quickScan();
};

function updateSetting(event) {
  const {enabled,approval}=event;
  const key=event.event==="careProtection" ? event.op : event.event;
  if (key==="schedule" || key==="loginStatus") {
    if (enabled || approval || event.requested===false) registrationFailures.delete(key);
    else if (event.requested) registrationFailures.add(key);
  }
  switch (key) {
    case "loginStatus":
      overview.login=event;
      el("login-help").hidden=!approval && !registrationFailures.has(key);
      break;
    case "downloadStatus":
      overview.downloads=event;
      el("downloads-help").hidden=!enabled || event.state!=="denied";
      break;
    case "schedule": el("daily-help").hidden=!approval && !registrationFailures.has(key); break;
    case "appUpdateStatus": overview.app=event; break;
    case "alertStatus":
      overview.alerts=event;
      setAutomaticControl("protection-alerts",event.requested);
      el("alerts-help").hidden=!event.requested || enabled;
      if (!el("alerts-help").hidden) el("protection-alerts").textContent="Paused";
      el("alerts-description").textContent=!el("alerts-help").hidden ?
        "Allow alerts from Mac Scanner in System Settings → Notifications." :
        "Get a notification when a background check needs attention. Filenames stay private.";
      break;
    case "startupAudit": case "aiAudit":
      setAutomaticControl(watchControls[key],enabled);
      break;
    case "history": overview.history=true; break;
    case "definitionHealth": overview.health=event.value; if (event.disk) overview.disk=event.disk; break;
    default: return false;
  }
  pendingSetup.delete(key);
  if (key==="downloadStatus" || key==="aiAudit") updateIncomingStatus();
  el("check-notice").hidden=!registrationFailures.size && el("daily-help").hidden && el("login-help").hidden &&
    el("downloads-help").hidden && el("alerts-help").hidden;
  el("setup-again").disabled=!settingsKnown() || pendingSetup.size>0;
  return true;
}

function textIfChanged(label,value) {
  if (label.textContent!==value) label.textContent=value;
}
function summaryRow(name,text,action,warning=false) {
  const button=el("summary-"+name);
  textIfChanged(button.querySelector("strong"),text);
  button.dataset.warning=String(!!warning);
  button.onclick=action;
}
function showWelcome(label,title,note,action,run,secondary,more,warning=false,running=false) {
  el("welcome").dataset.warning=String(warning);
  el("welcome").dataset.running=String(running);
  textIfChanged(el("overview-label"),label);
  textIfChanged(el("overview-title"),title);
  textIfChanged(el("overview-note"),note);
  const primary=el("overview-action"), other=el("overview-secondary");
  textIfChanged(primary,action);
  primary.onclick=run || null;
  primary.disabled=!run;
  other.hidden=!more;
  textIfChanged(other,secondary || "");
  other.onclick=more || null;
}
const reviewPages={aiAudit:"skills",startupAudit:"startup"};
function renderOverview() {
  el("setup-again").disabled=!settingsKnown() || pendingSetup.size>0;
  if (el("overview").hidden) return;
  textIfChanged(el("quick-now").querySelector("span"),active ? "View scan" : "Quick scan");
  el("quick-now").disabled=scanSubmitting && !active;

  const {downloads,login,alerts,app,health}=overview;
  const items=historyItems(), last=items[0], pending=items.some(needsReview);
  const latest=()=>last ? openReport(last) : showHistory();
  const definitions=()=>manageChecks("refresh-protection");
  const updating=activeFeeds.size>0;
  const missing=!!health?.missing?.length || !health?.success?.checked;
  const verified=Date.parse(health?.success?.checked);
  const stale=!missing && (!Number.isFinite(verified) || Date.now()-verified>86400000 || verified>Date.now()+300000);
  const aiDelayed=aiUpdateDelayed();
  const updateFailed=!!health?.failure || feedStatus.get("definitionRefresh")==="retry";
  const access=downloads.enabled && downloads.state==="denied";
  const needsLogin=login.approval || schedule.approval;
  const noAlerts=alerts.requested && !alerts.enabled;
  const permission=()=>openSettings("login");
  const allowDownloads=()=>openSettings("downloads");
  const allowAlerts=()=>openSettings("notifications");
  const manual=()=>manageChecks();
  const activeDownloads=downloads.enabled && downloads.state==="ready";

  const lastText=last ? headline(last)+" · "+stamp(last.finished) :
    historyIncomplete ? "History unavailable" : overview.history ? "No scans yet" : "Checking…";
  summaryRow("latest",lastText,latest,historyIncomplete || (last && (partial(last) || needsReview(last))));
  summaryRow("downloads",!downloads.enabled ? "Off" : access ? "Allow access" :
    !activeDownloads ? "Starting…" : downloads.unchecked ? downloads.unchecked+" unchecked" :
    downloads.pending ? "Retry pending" : downloads.checking || downloads.queued ? "Checking…" : "Watching",
    access ? allowDownloads : ()=>manageChecks("watch-downloads"),access || downloads.unchecked || downloads.pending);
  summaryRow("schedule",schedule.approval ? "Allow in Settings" : schedule.enabled ? "9 AM" : "Off",
    schedule.approval ? permission : ()=>manageChecks("daily-quick"),schedule.approval);
  summaryRow("login",login.approval ? "Allow in Settings" : login.enabled ? "On" : "Off",
    login.approval ? permission : ()=>manageChecks("open-at-login"),login.approval);
  summaryRow("alerts",noAlerts ? "Allow alerts" : alerts.enabled ? "On" : "Off",
    noAlerts ? allowAlerts : ()=>manageChecks("protection-alerts"),noAlerts);
  summaryRow("updates",updating ? "Checking…" : updateFailed ? "Retry needed" :
    !health ? "Unavailable" : missing ? health.success ? "Missing" : "Before first scan" :
    stale ? "Check again" : aiDelayed ? "AI update delayed" :
    "Verified "+new Date(verified).toLocaleDateString(undefined,{month:"short",day:"numeric"}),
    definitions,!updating && (updateFailed || aiDelayed || stale || !health || (missing && health.success)));
  const appFailed=["failed","invalid","rateLimited","deferred","wrongMac"].includes(app.status);
  summaryRow("app",appFailed ? "Check details" : app.status==="available" ? "Update ready" :
    app.status==="checking" ? "Checking…" : app.daily ? "Daily" : "Off",()=>manageChecks("release-check"),appFailed);
  for (const [op,name] of [["aiAudit","ai"],["startupAudit","startup"]]) {
    const state=securityChecks[op], warn=reviewWarning(state);
    const issue=state.issue ? "Check failed" : state.value?.flagged ? "Review" : "See details";
    summaryRow(name,state.busy ? "Checking…" : warn ? (state.enabled ? issue : "Off · "+issue) :
      !state.enabled ? "Off" : state.value ? "Watching" : "Starting…",()=>goCare(reviewPages[op]),warn && !state.busy);
  }

  const disk=overview.disk, low=lowDisk(disk);
  summaryRow("storage",disk ? diskText(availableSpace(disk))+" available" : "Find large folders",()=>goCare("storage"),low);

  // Choose one useful next step, without hiding other gaps in the list below.
  const configured=settingsKnown() && recommendedSettings().every(([,enabled])=>enabled);
  const canSetUp=settingsKnown() && !pendingSetup.size && !configured;
  const attention=(title,note,action,run)=>showWelcome("Needs attention",title,note,action,run,
    canSetUp ? "Set up checks" : "Manage checks",canSetUp ? showSetup : manual,true);
  if (pending) return attention("Review flagged files","Keep these files closed. Review the results before deciding what to do.",
    "Review findings",()=>showHistory("review"));
  if (!settingsKnown() || pendingSetup.size) {
    return showWelcome("Automatic checks",pendingSetup.size ? "Setting up checks…" : "Checking settings…",
      pendingSetup.size ? "Respond to any macOS permission requests. You can keep using Mac Scanner." :
      "Reading the settings on this Mac.","Checking…",null,"Manage checks",manual);
  }
  const ai=securityChecks.aiAudit;
  const flagged=reviewSignal(ai.value);
  if (flagged) {
    const concern=flagged.serious && !reportedRow(flagged);
    const code=concern ? null : skillSignal(flagged.reasons);
    const advice=concern ? "An installed file contains signs of high concern. Don’t use it until you’ve reviewed the flagged lines." :
      code ? reviewAdvice(flagged,code) : "An installed tool matches a security report. Check the details before using it.";
    return attention(code ? "Check an AI skill" : "Review an AI tool",
      ai.issue ? "A previous check flagged an item. Check again before using it." : advice,
      "Open AI security",()=>goCare("skills"));
  }
  if (highConcern(securityChecks.startupAudit.value)) {
    return attention("Check a startup item",
      "Something that starts automatically shows signs of high concern. Find out what installed it.",
      "Open Startup & add-ons",()=>goCare("startup"));
  }
  const arrived=securityChecks.aiDownloads;
  if (reviewWarning(arrived)) {
    return attention("Check a new download",
      arrived.issue || (arrived.value?.flagged ? "A download contains AI instructions that need review. Keep the file closed." :
        "Some downloads couldn’t be checked for AI instructions. Keep them closed until you review them."),
      "See downloads",()=>{
        goCare("skills");
        el("aiDownloads-result").focus({preventScroll:true});
        el("aiDownloads-result").scrollIntoView({block:"start"});
      });
  }
  if (access) return attention("Allow Downloads access",
    "Checks are paused. Turn on Downloads Folder for Mac Scanner in Files & Folders, then come back.",
    "Open Files & Folders",allowDownloads);
  if (needsLogin) return attention("Allow login items",
    "In Login Items, allow Mac Scanner to "+(login.approval && schedule.approval ?
      "open at login and run daily scans." : login.approval ? "open when you sign in." : "run daily scans."),
    "Open Login Items",permission);
  if (registrationFailures.size) return attention("Check login settings",
    "macOS couldn’t turn on "+(registrationFailures.has("schedule") ? "the daily scan" : "Open at login")+
    ". Review Login Items, then try again in Manage checks.","Open Login Items",permission);
  if (noAlerts) return attention("Allow notifications",
    "To see warnings when this window is closed, allow notifications and choose a banner or alert in Settings.",
    "Open Notifications",allowAlerts);
  if (updateFailed && !updating) return attention("An update didn’t finish",
    "Some threat information could be out of date. Check your connection and review when to try again.",
    "Review updates",definitions);
  if (downloads.enabled && downloads.unchecked) {
    if (!active && last?.scope==="quick" && partial(last)) return attention("Review missed downloads",
      "The quick scan didn’t cover everything. See what was missed before trying again.","View report",latest);
    return attention("Check missed downloads",
      "Some downloads still haven’t been checked. Keep them closed and run a quick scan to check Downloads again.",
      active ? "View scan" : "Run quick scan",quickScan);
  }
  if (historyIncomplete) return attention("History is incomplete","Some earlier results couldn’t be loaded. Check the available reports.",
    "Open history",()=>showHistory());
  if (!configured) {
    const some=downloads.enabled || login.enabled || schedule.enabled || ai.enabled || securityChecks.startupAudit.enabled;
    return showWelcome(some ? "Some checks are off" : "Automatic checks off",
      some ? "Choose your checks" : "Set up your Mac",
      "Check new downloads, scan each morning and watch for changes to AI tools and startup items. You decide what to remove.",
      some ? "Review setup" : "Set up checks",showSetup,"Choose individually",manual);
  }
  if (!activeDownloads || !overview.history || updating || active || scanSubmitting ||
      Object.keys(watchControls).some(op=>securityChecks[op].busy)) {
    return showWelcome("Automatic checks","Checks in progress",
      active ? "View the current scan for progress and results. Other tools are still available." :
        "Mac Scanner is checking access and threat information. You can keep using your Mac.",
      active ? "View scan" : "Manage checks",active ? openScanner : manual);
  }
  if (missing) return attention("Get threat updates",
    "Start a quick scan to download and verify the latest virus definitions before checking files.",
    "Run quick scan",quickScan);
  if (stale) return attention("Check for updates",
    "We can’t confirm a recent check for threat updates. Refresh protection before opening new files.",
    "Review updates",definitions);
  if (last && (last.state!=="finished" || last.skipped || last.saved===false)) return attention("Review the last scan",
    last.saved===false ? "The last report couldn’t be saved. Review it before you quit." :
      "The last scan didn’t check everything. See what was missed and how to retry.","View report",latest);
  if (downloads.pending) return attention("A download is waiting",
    "Keep it closed. Mac Scanner will try again automatically while the app is running.",
    "See next check",()=>manageChecks("watch-downloads"));
  for (const [op,tab] of Object.entries(reviewPages)) {
    const check=securityChecks[op];
    if (!check.value || check.issue || (check.value.flagged && !check.value.unchangedReview)) {
      return attention(op==="aiAudit" ? "Review AI tools" : "Review startup items",
        !check.value || check.issue ? "The last check didn’t finish. Open the details to try again." :
          "Make sure you recognize these items before using them. A change alone doesn’t mean there’s a virus.",
        "See details",()=>goCare(tab));
    }
  }
  // Only separate the AI delay after confirming recent virus definitions and
  // surfacing any findings, missed files or permission issues above.
  if (aiDelayed) return attention("AI updates delayed",
    "Virus definitions were checked "+stamp(health.success.checked)+
    ". Mac Scanner will retry automatically. Wait to install new AI tools until the update finishes.",
    "Review updates",definitions);
  if (!last) return showWelcome("Automatic checks set up","Ready for a first scan",
    "Run a quick scan now or leave it for the next daily check at 9 AM.","Run quick scan",quickScan);
  if (appFailed) return attention("Check for a new version",
    "Mac Scanner couldn’t finish an app update. This is separate from the threat updates used for scans.",
    "View app updates",()=>manageChecks("release-check"));
  if (low) return attention("Free up some space",
    "Only "+diskText(availableSpace(disk))+" is left on this Mac. See what’s using the rest and what you can safely clear.",
    "See what’s using space",()=>goCare("storage"));
  const attentionNeeded=Object.keys(watchControls).some(op=>reviewWarning(securityChecks[op]));
  if (attentionNeeded) return showWelcome("Automatic checks","Checks are on",
    "Some items still need review. See the latest details before using them. Nothing was removed.",
    "See details",()=>goCare(reviewWarning(ai) ? "skills" : "startup"));
  return showWelcome("Automatic checks","Checks are on",
    "Mac Scanner watches Downloads and checks for changes to AI tools and startup items. "+
      (alerts.enabled ? "Close the window and leave the app running to get warnings." : "Notifications are off. Check here for results."),
    alerts.enabled ? "View scan history" : "Manage notifications",alerts.enabled ? ()=>showHistory() : ()=>manageChecks("protection-alerts"),
    null,null,false,true);
}

window.receiveScanner=event=>{
  if (event.event==="interfaceMode") { changeMode(event.advanced); return; }
  applyScannerEvent(event);
  // No timers, scan byte counters or per-file events drive the Home view.
  if (updateSetting(event) || ["scanStarted","scanError","result","downloadReport","scanQueue","error"].includes(event.event) ||
      (event.event.startsWith("care") && (reviewPages[event.op] || ["aiDownloads","definitionRefresh","ruleRefresh","indicatorRefresh"].includes(event.op)))) {
    renderOverview();
  }
};
showScreen("overview");
if (window.webkit?.messageHandlers?.scanner) send("ready");
