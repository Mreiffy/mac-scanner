"use strict";
const careTabs = {"review":"Mac care","cleanup":"Cleanup","storage":"Storage","apps":"Applications","performance":"Performance","vault":"Quarantine","skills":"AI security","startup":"Startup & add-ons"};
let latestUpdateIssue = "";
const recentActions = [];
const preflightResults = [];
let skillURL = "", skillPackage = false, ruleStatus = "The app checks for new rules every six hours and before each URL check.";
let indicatorStatus = "Checking signed AI package reports…";
let integrations = {};
let manualPackage = false;
let careTab = "review", careReview = null, careVault = [], careUpdates = null, careMetrics = null;
let careLoaded = false;
let schedule = {};
const careJobs = new Map();
const jobIssues = new Map();
let focusedJob = null;
const revisions = {review:0, updates:0, vault:0};
const jobLabels = {ruleRefresh:"Refreshing AI rules",integrations:"Checking integrations",inventory:"Review running", storage:"Checking storage", combined:"Review running", updates:"Checking updates", performance:"Measuring activity", overview:"Loading workspace"};
const reviewTabs = ["review","cleanup","storage","apps"];
function updateSchedule(value) {
  schedule = value;
  const on = Boolean(value.enabled || value.approval);
  setAutomaticControl("daily-quick", on);
  if (value.approval) el("daily-quick").textContent = "Pending";
  el("daily-description").textContent = value.approval ? "Approve Mac Scanner in System Settings → Login Items to start daily scans." :
    value.enabled && value.next ? "Next scan " + stamp(value.next) : "Scan at 9 AM local time while you’re signed in.";
  if (!el("care").hidden && careTab === "review") renderCare();
}
function setAutomaticControl(id, enabled) {
  const button = el(id);
  button.disabled = false;
  button.setAttribute("aria-checked", String(enabled));
  button.textContent = enabled ? "On" : "Off";
}
for (const [id,op] of [["release-check","check"],["release-daily","daily"],["release-install","onQuit"]]) {
  el(id).onclick=()=>send("appUpdate",{op});
}
function showAppUpdates(event) {
  const status=event.status, check=el("release-check");
  const labels={
    never:"No app check yet", checking:"Checking for a new version…", verifying:"Verifying the update…",
    noRelease:"No public release yet", current:"No newer release available",
    available:event.version ? "Version "+event.version+" available" : "New release available",
    deferred:"Installation deferred", rateLimited:"GitHub temporarily limited requests",
    failed:"Couldn’t check for updates", invalid:"Unverified release information", wrongMac:"No compatible update for this Mac"
  };
  const failed=["rateLimited","failed","invalid","wrongMac","deferred"].includes(status);
  const retry=event.daily && ["rateLimited","failed","deferred"].includes(status);
  el("release-status").textContent=labels[status] || "Status unavailable";
  el("release-status").dataset.warning=String(failed);
  const info=["Installed "+event.installed];
  if (event.checked) info.push((failed ? "Attempted " : "Checked ")+stamp(event.checked));
  if (retry) info.push("Retrying in about an hour");
  if (event.onQuit && status==="available" && event.version) info.push("Scheduled for quit");
  el("release-time").textContent=info.join(" · ");
  check.disabled=["checking","verifying"].includes(status);
  check.textContent=status==="available" ? "Review update…" : "Check now";
  setAutomaticControl("release-daily",event.daily);
  setAutomaticControl("release-install",event.onQuit);
  el("release-install").hidden=!event.eligible;
  el("release-install").disabled=!event.eligible || !event.daily;
  el("install-mode").textContent=event.eligible ? "Install on quit" : "Manual installation";
  el("install-note").textContent=event.eligible ? event.daily ?
    "Install only verified, notarized updates from this publisher after you quit." :
    "Enable daily checks to use this option." :
    "Automatic installation requires a notarized release in a writable Applications folder. Threat definitions still update automatically.";
}
for (const [id,action] of [["open-at-login","openAtLogin"],["daily-quick","schedule"],["watch-downloads","watchDownloads"],["keep-ready","keepReady"]]) {
  const button = el(id);
  button.onclick = () => {
    if (send(action,{enabled:button.getAttribute("aria-checked") !== "true"})) button.disabled = true;
  };
}
function updateDownloads(value) {
  setAutomaticControl("watch-downloads", value.enabled);
  if (value.enabled && value.state === "denied") el("watch-downloads").textContent = "Paused";
  if (value.enabled && value.state === "starting") el("watch-downloads").textContent = "Starting…";
  const description = "Check new files in Downloads once they settle. Files can open before checks finish.";
  const notices = [];
  if (value.priority) notices.push("Checking new downloads between files in the current scan.");
  else if (value.checking) notices.push("Checking " + value.checking + (value.checking === 1 ? " file." : " files."));
  if (value.queued) notices.push(value.queued + (value.queued === 1 ? " file queued." : " files queued."));
  if (value.pending) notices.push(value.pending + (value.pending === 1 ? " file" : " files") +
    " waiting. Next check around " + stamp(value.retryAt) + ". Keep Mac Scanner running.");
  if (value.unchecked) notices.push(value.unchecked + (value.unchecked === 1 ? " file" : " files") +
    " still unchecked after three retries. Scan these files manually.");
  if (value.lastCheck && !notices.length) notices.push("Watching Downloads. Last completed check " + stamp(value.lastCheck) + ".");
  el("download-description").textContent = !value.enabled ? description :
    value.state === "denied" ? "Paused. Allow access to Downloads in System Settings → Privacy & Security." :
    value.state === "starting" ? "Checking folder access…" :
    notices.length ? notices.join(" ") : "Watching Downloads. Files can open before checks finish.";
}
function scheduleControls(box) {
  const section = node("div", "", "detail");
  section.append(node("strong", "Daily Quick Scan"));
  const message = schedule.approval ? "Approve Mac Scanner in Login Items to start daily scans."
    : schedule.enabled ? "Next scan " + stamp(schedule.next) : "Off. Scan at 9:00 AM local time while you’re signed in.";
  section.append(node("p", message, "meta"));
  if (schedule.approval) section.append(control("Open Login Items", () => requestCare("open",{destination:"login"}),"text-button"));
  const on = schedule.enabled || schedule.approval;
  section.append(control(on ? "Turn off daily scans" : "Turn on daily scans", event => {
    event.currentTarget.disabled = true;
    send("schedule",{enabled:!on});
  }, "text-button"));
  box.append(section);
}
window.addEventListener("focus", () => { if (!el("home").hidden || !el("overview").hidden || (!el("care").hidden && careTab === "review")) send("scheduleStatus"); });
const completedActions = new Map();
const selectedItems = new Set();
const expandedGroups = new Set();
const storageSections = {large:"Large files", old:"Older files", duplicates:"Verified duplicates", similar:"Similar photos", cloud:"Large cloud files"};
function sizeText(bytes) {
  if (bytes < 1024) return bytes + " B";
  const units = ["KiB","MiB","GiB","TiB"];
  let n = bytes / 1024, u = 0;
  while (n >= 1024 && u < units.length - 1) { n /= 1024; u++; }
  return n.toLocaleString(undefined,{maximumFractionDigits:1}) + " " + units[u];
}
function control(label, fn, cls="secondary") {
  const b=node("button",label,cls); b.onclick=fn; return b;
}
function reviewJob() {
  return careJobs.get("inventory") || careJobs.get("combined");
}
function conflict(op) {
  if (op === "uninstallSelf" && (active || scanQueue.length || careJobs.size)) return "Finish running tasks before uninstalling Mac Scanner.";
  if (careJobs.has(op)) return "This check is already running.";
  if (op === "scan" && scanSubmitting) return "Adding scan…";
  return "";
}
function refKey(ref) { return [ref.source,ref.id,ref.index].join("/"); }
function reserved(key) {
  return key && [...careJobs.values()].some(job => job.refs?.includes(key));
}
function owner() {
  if (!el("results").hidden && visibleReport) return visibleReport.id;
  return el("care").hidden ? "" : careTab;
}
function operationButton(label, op, run, cls) {
  const b = control(label, run, cls);
  b.dataset.operation = op;
  return b;
}
function refreshControls() {
  for (const b of document.querySelectorAll("[data-operation], .scan-selection, #start")) {
    const reason = reserved(b.dataset.ref) ? "An action on this item is already pending." :
      conflict(b.dataset.operation || (b.id === "start" || b.classList.contains("scan-selection") ? "scan" : ""));

    b.disabled = Boolean(reason);
    b.title = reason;
  }
  chooseScope(scope);
  el("repeat").textContent = active ? "Queue another scan" : "Scan again";
  refreshActivity();
}
function paintFeedback() {
  const inCare = !el("care").hidden;
  const location = owner();
  const focused = careJobs.get(focusedJob);
  const job = (focused && (focused.owner === location || (inCare && focused.tab === careTab)) && focused) ||
    [...careJobs.values()].find(j => j.requestID && j.owner === location) ||
    (inCare && (careTab === "storage" && careJobs.get("storage") || reviewTabs.includes(careTab) && reviewJob() || (careTab === "apps" && careJobs.get("updates")) ||
    (careTab === "performance" && careJobs.get("performance")) || careJobs.get("overview")));
  const busy = Boolean(job);
  const message = job?.message || jobIssues.get(location) || "";
  const feedback = el("care-feedback");
  (el("results").hidden ? el("care-content") : el("result-counts")).before(feedback);
  feedback.hidden = !message || (!inCare && el("results").hidden);
  feedback.classList.toggle("busy", busy);
  if (el("care-status").textContent !== (message || "")) el("care-status").textContent = message || "";
  el("care-content").setAttribute("aria-busy",String(busy));
  el("stop-review").hidden = !job || !["inventory","storage","combined","skillCheck"].includes(job.op);
  el("stop-review").dataset.job = job?.requestID || job?.op || "";
  el("stop-review").disabled = Boolean(job?.cancelling);
  el("stop-review").textContent = job?.cancelling ? "Cancelling…" : job?.op === "skillCheck" ? "Cancel check" : "Cancel review";
  el("care-elapsed").hidden = !busy;
  careClock = null;
  if (busy && !feedback.hidden) {
    const start = job.started;
    const tick = () => el("care-elapsed").textContent = elapsedText(Math.floor((performance.now() - start) / 1000));
    careClock = tick;
  }
  syncClocks();
}
function requestCare(op, extra={}, message="Working…", label=message) {
  if (conflict(op)) return;
  const refs = (extra.refs || (extra.ref ? [extra.ref] : [])).map(refKey);
  if (op !== "locate" && refs.some(reserved)) { error("An action on this item is already pending."); return; }
  const check = Object.hasOwn(jobLabels, op);
  const requestID = check ? null : crypto.randomUUID();
  const tab = {ruleRefresh:"skills", updates:"apps", performance:"performance", combined:"review", storage:"storage"}[op] || careTab;
  const location = check ? tab : owner();
  if (!["ruleRefresh","integrations"].includes(op)) error("");
  if (!send("care",{op,...extra,requestID})) return;
  careJobs.set(requestID || op, {op, tab, owner:location, reportID:!check && !el("results").hidden ? visibleReport?.id : null,
    requestID, label:check ? jobLabels[op] : label, refs:op === "locate" ? [] : refs, message, started:performance.now(), revisions:{...revisions},
    host:extra.host, url:extra.url, package:extra.package});
  if (!["overview","ruleRefresh","integrations"].includes(op)) jobIssues.delete(location);
  if (op === "skillCheck") focusedJob = requestID;
  paintFeedback();
  refreshControls();
  if (op === "combined" && !careJobs.has("updates")) startUpdateCheck();
}
function startUpdateCheck() {
  requestCare("updates", {}, "Refreshing Homebrew and checking installed casks…");
}
function careAction(label, ref, operation, name) {
  const key=[ref.source,ref.id,ref.index].join("/");
  if (completedActions.has(key)) return node("span",completedActions.get(key),"meta");
  const b=operationButton(label,operation === "upgrade" ? "upgrade" : "file",()=>requestCare("act",{ref,operation},"Preparing your confirmation…",label.replace(/…$/,"") + (name ? " · " + name.split("/").pop() : "")),"text-button remedy");
  b.dataset.ref=key;
  return b;
}
function goCare(tab="review", jobID=null) {
  focusedJob = jobID;
  const entering = el("care").hidden;
  careTab = tab;
  if (tab === "skills") for (const result of preflightResults) result.unread = false;
  showScreen("care");
  renderCare();
  el("care-title").focus();
  if (tab === "performance") requestCare("performance", {}, "Measuring current activity…");
  else if (tab === "skills") refreshConnections();
  else if (tab !== "startup" && (entering || !careLoaded || tab === "vault")) requestCare("overview", {}, "Reading your saved review…");
}
function listRows(box, title, rows, countLabel=true) {
  const section=node("details","","care-group");
  section.open = expandedGroups.has(title);
  section.ontoggle = () => {
    if (!section.isConnected) return;
    if (section.open) expandedGroups.add(title);
    else expandedGroups.delete(title);
  };
  const header=node("summary",title + (countLabel ? " · " + rows.length : ""));
  section.append(header);
  if (!rows.length) section.append(node("p","No items in this review.","meta"));
  // IDs belong to one review. Never carry a selection over to a fresh inventory.
  const selected = () => rows.filter(item => selectedItems.has(item.id));
  const bulk = rows.length && rows.every(item=>["junk","duplicate"].includes(item.kind));
  let apply;
  function updateSelection() {
    const items = selected();
    const total = items.reduce((sum,item) => sum + item.bytes, 0);
    apply.hidden = !items.length;
    apply.textContent = "Review " + items.length + (items.length === 1 ? " file" : " files") + " · " + sizeText(total) + "…";
  }
  if (bulk) {
    apply=operationButton("Review selected files…","file",()=>requestCare("batch",{refs:selected().map(({id})=>({source:"catalog",id}))},"Checking selected files…"));
    updateSelection();
    section.append(apply);
  }
  for (const item of rows) {
    const row=node("div","","detail");
    if (bulk && !completedActions.has(["catalog",item.id,undefined].join("/"))) {
      const label=node("label","","select-row"), check=document.createElement("input");
      check.type="checkbox";
      check.checked = selectedItems.has(item.id);
      check.onchange=()=>{
        if(check.checked) selectedItems.add(item.id);
        else selectedItems.delete(item.id);
        updateSelection();
      };
      label.append(check,node("strong",item.name));row.append(label);
    } else row.append(node("strong",item.name || item.path));
    row.append(node("div",item.reason,"meta"));
    if (item.path && item.name) row.append(node("div",item.path,"detail-path"));
    if (item.bytes !== undefined && !["app","app-cache","app-data"].includes(item.kind)) row.append(node("span",sizeText(item.bytes),"meta"));
    const actions=node("div","","row-actions");
    const ref={source:item.kind==="update"?"updates":"catalog",id:item.id};
    if (item.kind!=="update") actions.append(control(["similar","duplicate"].includes(item.kind)?"Show both in Finder":"Show in Finder",()=>requestCare("locate",{ref},"Locating item…"),"text-button"));
    if (item.kind==="app") actions.append(careAction("Uninstall…",ref,"uninstall",item.name));
    else if (item.kind==="update") actions.append(careAction("Update…",ref,"upgrade",item.name));
    else if (item.kind==="icloud") actions.append(careAction("Remove local download…",ref,"evict",item.name));
    else if (!["cloud","similar"].includes(item.kind)) actions.append(careAction("Move to Trash…",ref,"trash",item.name));
    row.append(actions); section.append(row);
  }
  box.append(section);
}
function links(box, destinations) {
  const buttons=node("div","","row-actions");
  for(const [name,destination] of destinations) buttons.append(control(name,()=>requestCare("open",{destination},"Opening macOS…"),"text-button"));
  box.append(buttons);
}
function renderCare() {
  const box = el("care-content");
  box.replaceChildren();
  el("care-title").textContent = careTabs[careTab];
  if (careTab === "skills") renderSkillChecks(box);
  else if (careTab==="startup") protectionPanel(box,["startupAudit"],"What can run automatically?",
    "Review launch agents, daemons, shell profiles and installed extensions for Chrome, Edge, Brave and Chromium. Save a comparison to spot changes. No files are modified.",
    "Look for changes each minute and review changed files, even with this window closed. Quit to stop.");
  else if(careTab==="review") {
    const hero=node("div","","care-hero"), copy=node("div","");
    copy.append(node("p","Review cleanup, storage, performance, and Homebrew updates, then run a quick malware scan.","intro"),
      operationButton("Review my Mac","combined",()=>requestCare("combined",{},"Reviewing files, apps, activity, and updates. A quick malware scan follows…"),"care-primary"));
    const art=document.createElement("img");art.src="folder.webp";art.alt="";hero.append(copy,art);box.append(hero);
    if(careReview) {
      box.append(node("p","Latest storage review · "+stamp(careReview.time),"meta"));
      const metrics=node("div","","metrics");
      for(const [one,many,k,tab] of [["cleanup item","cleanup items","cleanup","cleanup"],["duplicate copy","duplicate copies","duplicates","storage"],["app","apps","apps","apps"]]) {
        const n=careReview.groups[k].length;
        metrics.append(control(n+" "+(n===1?one:many),()=>goCare(tab),"text-button"));
      }
      box.append(metrics);
    }
    scheduleControls(box);
    if (latestUpdateIssue) box.append(node("p","App update check unavailable: "+latestUpdateIssue,"meta"));
    links(box,[["Privacy settings","privacy"],["macOS updates","system"]]);
    box.append(operationButton("Uninstall Mac Scanner…","uninstallSelf",()=>requestCare("uninstallSelf",{},"Preparing your confirmation…"),"text-button uninstall-self"));
  } else if(careTab==="vault") {
    box.append(node("p","You can leave files isolated here. Only restore a file if you’ve verified it’s safe. Permanent deletion can’t be undone.","intro"));
    if (!careVault.length && careLoaded) {
      const empty = node("div", "", "empty-state");
      empty.append(node("strong", "Quarantine is empty."), node("p", "When a scan flags a file, open its report to review the match and quarantine it.", "meta"),
        control("Open scan history", showHistory, "secondary"));
      box.append(empty);
    }
    for(const v of careVault) {
      const r=node("div","","detail");
      const filename=node("strong",v.path.split("/").pop() || v.path);
      filename.dir="auto";
      r.append(filename,node("div",v.path,"detail-path"),node("span",stamp(v.time)+" · "+sizeText(v.bytes),"meta"));
      const reason=node("details","","signature");
      reason.append(node("summary","Why this file was isolated"),node("p",v.reason,"meta"));
      r.append(reason);
      const actions=node("div","","row-actions"),ref={source:"vault",id:v.id};
      if (v.notice) r.append(node("p",v.notice,"meta"));
      if (!v.blocked) {
        actions.append(careAction(v.interrupted?"Finish restore…":"Restore…",ref,"restore",v.path));
        if (!v.interrupted) {
          const erase=careAction("Delete permanently…",ref,"erase",v.path);
          erase.classList.add("permanent");
          actions.append(erase);
        }
      }
      r.append(actions);box.append(r);
    }
  } else if(careTab==="performance") {
    box.append(node("p","Inspect disk space, CPU use, memory, and running apps.","intro"),operationButton("Refresh activity","performance",()=>requestCare("performance",{},"Measuring current activity…")));
    if(careMetrics) {
      const m=careMetrics;
      box.append(node("p",sizeText(m.free)+" free of "+sizeText(m.total)+" · One-minute load average "+m.load.toFixed(1),"meta"));
      for(const [label,k] of [["Highest CPU use","cpu"],["Highest memory use","memory"]]) {
        box.append(node("h2",label));
        for(const item of m[k]) {
          const row=node("div","","compact-row");
          row.append(node("span",item.name),node("strong",k==="cpu"?item.cpu+"%":sizeText(item.rss)));
          box.append(row);
        }
      }
    }
    if (careMetrics?.running?.length) {
      box.append(node("h2","Running apps"));
      for (const app of careMetrics.running) {
        const row=node("div","","compact-row"); row.append(node("span",app.name),control("Request quit…",()=>requestCare("quitApp",{id:app.id},"Preparing your confirmation…"),"text-button")); box.append(row);
      }
    }
    links(box,[["Open Activity Monitor","activity"],["Manage login items","login"]]);
  } else {
    const descriptions={cleanup:"Review user cache and log files last modified over 30 days ago.",apps:"Uninstall an app, review its matching data, or check for updates."};
    if (careTab === "storage") renderStorage(box);
    else box.append(node("p",descriptions[careTab],"intro"));
    const reviewCard = node("div", "", "review-card");
    const reviewedCleanup = careTab==="cleanup" && careReview;
    reviewCard.append(node("h2", careTab === "storage" ? "Large files and duplicates" : "File and app review"),
      node("p", careTab === "storage" ? "Review large files, older items, exact copies and similar photos in your main folders." :
        "One review finds items for Cleanup, Storage, and Applications. You choose what to remove.", "meta"),
      operationButton(careReview ? "Refresh file review" : "Review files and apps", "inventory",
        () => requestCare("inventory", {}, "Starting the file and app review…"), reviewedCleanup || careTab === "storage" ? "secondary" : "care-primary"));
    if (!reviewedCleanup) box.append(reviewCard);
    if(careReview) {
      box.append(node("p","Reviewed "+stamp(careReview.time)+" · Up to 120 items per group","meta"));
      const w=careReview.warnings;
      const access=w.inaccessible ? w.inaccessible+(w.inaccessible===1 ? " item was" : " items were")+" inaccessible or changed during this review" : "";
      if(access || w.comparison_limit || w.photo_limit) box.append(node("p",[access,w.comparison_limit?"Duplicate comparison reached its work limit":"",w.photo_limit?"Photo comparison limited to 800 images":""].filter(Boolean).join(" · "),"meta"));
      const g=careReview.groups;
      if(reviewedCleanup) {
        const remaining=g.cleanup.filter(item=>!completedActions.has(refKey({source:"catalog",id:item.id})));
        const count=remaining.length;
        const bytes=remaining.reduce((sum,item)=>sum+item.bytes,0);
        const candidates=node("div","","review-card");
        candidates.append(node("h2",count ? count+(count===1 ? " file to review" : " files to review")+" · "+sizeText(bytes) : "No files left to review"),
          node("p","You choose what to remove. Apps may recreate cached files. Moving items to the Trash won’t free space until you empty it.","meta"));
        listRows(candidates,"Cache and log files",g.cleanup);
        box.append(candidates,reviewCard);
      }
      if(careTab==="storage" && careReview.usage && !storageMap) {
        const sizes=Object.entries(careReview.usage).sort((a,b)=>b[1]-a[1]);const high=sizes[0]?.[1] || 1;
        box.append(node("h2","Files by folder"));
        for(const [name,n] of sizes) {
          const row=node("div","","usage-row"),meter=document.createElement("meter");meter.max=high;meter.value=n;meter.setAttribute("aria-label",name);
          row.append(node("span",name),meter,node("strong",sizeText(n)));box.append(row);
        }
      }
      if(careTab==="storage") for(const [k,label] of Object.entries(storageSections)) listRows(box,label,g[k] || []);
      if(careTab==="apps"){ listRows(box,"Installed apps",g.apps);listRows(box,"Associated app data",g.leftovers); }
    }
    if(careTab==="apps") {
      const updates = node("div", "");
      updates.id = "app-updates";
      box.append(updates);
      renderUpdates();
    }
  }
  paintFeedback();
  refreshControls();
}
const verdicts = {no_known_matches:"No known matches",review_required:"Review required",blocked:"Blocked",incomplete:"Check incomplete"};
const checkReasons = {
  "reported-skill-source":"This source was reported in the skills.sh attack. Don’t use the skill. If it’s installed, stop any tasks using it and remove it from your AI app.",
  "reported-skill-related":"Researchers listed this repository for review. Don’t install from it until you can confirm the publisher.",
  "reported-skill-file":"This matches a file JFrog analyzed in the skills.sh attack. Stop using the skill and remove it from your AI app.",
  "reported-skill-archive":"This ZIP matches a listing in the reported campaign. Keep it closed. If you used it, check your installed tools.",
  "reported-skill-pattern":"This file contains a pattern seen in malicious skills. Don’t run the setup script. Verify the original with its publisher.",
  "reported-skill-trace":"This matches a replacement file seen after a malicious skill ran. Stop using the skill and review it on every device where you used it.",
  "reported-skill-record":"An install record matches a reported download. Check the skill in your AI app. This record alone can’t tell you if it ran.",
  "reported-skill-reference":"This file mentions a source linked to the skills.sh incident. Don’t follow that link. A mention alone doesn’t mean anything ran.",
  "reported-repository-reference":"This file mentions a repository with a release flagged by threat.cafe. Verify the exact version before using it.",
  "confirm-skill-publisher":"Find the skill on the publisher’s own website. Compare the GitHub owner and repository below, then check the original folder link.",
  "install-script":"The skill asks you to run a setup script. Leave it off until you understand what the script does.",
  "packed-script":"A helper includes signs of unpacking and running hidden code. Don’t run it until it has been reviewed.",
  use_skill_check:"Use AI security to check the skill link. A directory page doesn’t contain the whole skill.",
  skill_directory_unverified:"We couldn’t identify one complete skill from this listing. Get the exact GitHub folder or ZIP from the original publisher.",
  github_source_changed:"GitHub redirected the request. Verify the current repository with the publisher and check its exact folder.",
  github_tree_incomplete:"GitHub didn’t return a complete file list. Ask the publisher for a complete ZIP.",
  "reported-artifact":"This file exactly matches a file reported as harmful by threat.cafe. Don’t use it.",
  "reported-package":"This file mentions a version reported as harmful by threat.cafe. Don’t install that version. Verify a replacement with the publisher.",
  "reported-package-name":"The package name matches a threat.cafe report that lists no specific version. Check the publisher and release before using it.",
  "reported-repository":"The requested repository has a harmful release reported by threat.cafe. Verify this specific revision before use.",
  indicators_unavailable:"Signed AI package reports are unavailable or out of date. Retry before using this file.",
  candidate_changed:"The file changed during the check. It wasn’t saved.",
  ...localReasons,
  archive_path_limit:"A file path is too long or deeply nested to check safely.",
  "override-instructions":"The text asks an assistant to ignore earlier instructions.",
  "hidden-instructions":"The text asks an assistant to hide actions from the user.",
  "credential-access":"The text refers to reading credentials or private keys.",
  "remote-shell":"The text contains a command that runs downloaded code without showing it first. Many official installers do this too. Check the address.",
  "disable-protection":"The text turns off or bypasses a macOS protection, such as the check on downloaded apps.",
  "reverse-shell":"This opens a remote control connection to this Mac. There’s no reason for a skill or guide to do this.",
  "password-request":"This tries to collect your Mac password through a script or pasted command. Don’t enter it.",
  "concealed-instructions":"Instructions are placed where a reader wouldn’t see them, such as in a comment or behind look-alike letters. An assistant would still read them.",
  "hidden-text":"The file contains invisible characters that can carry a message to an assistant.",
  "encoded-instructions":"An encoded value decodes to commands or instructions. Encoding like this hides what will run.",
  "secret-transfer":"The text reads credentials and sends data out in nearby lines.",
  "suspicious-download":"This downloads from a numeric address or paste site, or uses a password-protected archive. Real malware campaigns use these to avoid checks.",
  "persistence":"This adds something that keeps running after you sign in, such as a launch agent or shell profile entry.",
  "destructive-command":"This includes a command that could erase your home folder or a disk.",
  "package-source":"This installs a package from outside the usual registry, or changes where packages come from.",
  "remote-instructions":"This tells an assistant to follow instructions from a web page. Its owner can change them later.",
  "lookalike-text":"Some words mix letters from different alphabets that look the same.",
  "external-transfer":"The text includes instructions for uploading local data.",
  "automatic-hooks":"The package references actions that run automatically.",
  "broad-agent-permissions":"The instructions request broad permission to run tools.",
  "encoded-execution":"The text includes a pattern for running encoded commands.",
  "additional-code-or-binary":"The package includes code or files that need manual review.",
  "executable-content":"A document contains executable content.",
  "opaque-content":"Some content could not be read as plain text.",
  "hidden-formatting":"Invisible formatting characters could conceal part of the text.",
  "hidden-package-content":"The package contains hidden files or folders.",
  "external-file-reference":"This points to a file stored separately. Check that file before using it.",
  "malware-signature":"ClamAV found a malware signature. Keep the file closed.",
  rule_refresh_failed:"Couldn’t verify the latest AI rules. Check your connection and try again.",
  malware_check_incomplete:"ClamAV could not finish. Check Threat definitions on the Scanner page and try again.",
  complete_skill_zip_required:"Provide the whole ZIP or a public GitHub skill folder to check the package.",
  skill_manifest_missing:"The package needs a nonempty SKILL.md. Choose the folder that contains it.",
  nonpublic_destination:"This is a nonpublic destination. Use a public HTTPS link.",
  source_not_found:"The file or folder was not found. Check the URL and public access.",
  public_access_denied:"The source denied access. Choose a public file or folder.",
  source_rate_limited:"The source is limiting requests. Try again later or check a direct public ZIP.",
  expected_markdown_or_zip:"Use a direct Markdown or ZIP link, or a public GitHub skill folder.",
  github_folder_limit:"Choose a smaller skill folder. GitHub checks cover up to 64 files and 4 MiB.",
  github_content_changed:"The folder changed while it was being checked. Try again with a link to a specific commit.",
  download_limit:"The download exceeds the 4 MiB limit.",
  download_unavailable:"The download failed. Check the source link and try again."
};
function skillSignal(reasons) {
  return ["reported-skill-file","reported-skill-source","reported-skill-record","reported-skill-archive",
    "reported-skill-trace","reported-skill-pattern","reported-skill-related","reported-skill-reference",
    "packed-script","install-script"].find(code=>reasons.includes(code));
}
function focusSkillForm() {
  el("skill-link").focus({preventScroll:true});
  el("skill-heading").scrollIntoView({block:"start"});
}
function skillLinkLabel(source) {
  // Copied listings can have the exact same name. Include the owner on each
  // card, even if a source was blocked before downloading metadata.
  const host=source.hostname.replace(/\.+$/,"");
  const parts=source.pathname.split("/").filter(Boolean);
  if (["skills.sh","www.skills.sh"].includes(host) && parts.length===3 &&
      parts.every(p=>/^[A-Za-z0-9_.-]{1,100}$/.test(p))) {
    const [owner,repo,skill]=parts;
    return host+" / "+(owner==="site" ? repo : owner+"/"+repo)+" / "+skill;
  }
  return host+" / "+(parts.pop() || "skill");
}
function updateIncomingStatus() {
  const label=el("incoming-status");
  if (!label) return;
  const watch=overview.downloads;
  const note=!securityChecks.aiAudit.enabled ? "Turn on watching to check Markdown and skill downloads." :
    !watch.enabled ? "Turn on Downloads monitoring to check new Markdown and skill packages too." :
    watch.state==="denied" ? "Allow Downloads access to check new files." :
    watch.state==="ready" ? "Also checking new Markdown and skill packages after they arrive in Downloads." :
      "Waiting for access to Downloads…";
  textIfChanged(label,note);
}
function openConnections() {
  goCare("skills");
  const panel=el("assistant-checks");
  panel.focus({preventScroll:true});
  panel.scrollIntoView({block:"start"});
}
function refreshConnections() {
  if (careJobs.has("integrations") || [...careJobs.values()].some(job=>job.op==="connectAssistant")) return;
  requestCare("integrations");
  renderAssistantConnections();
}
function assistantPanel() {
  const panel=node("section","","assistant-checks");
  panel.id="assistant-checks";
  panel.tabIndex=-1;
  panel.setAttribute("aria-labelledby","assistant-title");
  const top=node("div","","assistant-header");
  const title=node("h2","Automatic skill checks");
  title.id="assistant-title";
  const refresh=control("Refresh",refreshConnections,"text-button");
  refresh.id="assistant-refresh";
  refresh.setAttribute("aria-label","Refresh assistant connections");
  top.append(title,refresh);
  const hosts=node("div","","assistant-hosts");
  hosts.id="assistant-hosts";
  hosts.setAttribute("aria-live","polite");
  const details=node("details","","assistant-help");
  details.append(node("summary","What gets checked?"),
    node("p","These checks run when a connected assistant sends a supported request, even after you quit Mac Scanner. Each request pauses before installation. Mac Scanner never installs a skill."),
    node("p","The assistant shares proposed shell commands locally. Claude Code can also share web requests. Public skill checks may contact GitHub and refresh protection sources. Only the latest outcome and time are saved."),
    node("p","Browsers, Terminal, cloud sessions and unsupported actions can bypass this check. A disabled or untrusted hook cannot protect you. Use Check a skill link if you’re unsure."));
  panel.append(top,node("p","Pause supported install requests in your assistant and check the source before it runs.","assistant-intro"),hosts,details);
  return panel;
}
const assistantOutcomes={
  blocked:"Source or file blocked",reported:"Reported source paused",review:"Review needed",
  publisher:"Confirm the publisher",unverified:"Source couldn’t be verified",checked:"Checked copy only · install paused",
  incomplete:"Check incomplete",busy:"Update in progress · request paused",test:"Test received"
};
function renderAssistantConnections() {
  const box=el("assistant-hosts");
  if (!box) return;
  const active=box.contains(document.activeElement) ? document.activeElement.id :
    document.activeElement===document.body ? box.dataset.returnTo : "";
  const expanded=box.querySelector(".assistant-test")?.open;
  const changing=[...careJobs.values()].find(job=>job.op==="connectAssistant");
  const reading=careJobs.has("integrations");
  const refresh=el("assistant-refresh");
  refresh.setAttribute("aria-disabled",String(reading || !!changing));
  refresh.textContent=reading ? "Refreshing…" : "Refresh";
  box.setAttribute("aria-busy",String(reading || !!changing));
  box.replaceChildren();
  for (const [host,name] of [["claude","Claude Code"],["codex","Codex"]]) {
    const connection=integrations.connections?.[host];
    const state=connection?.state;
    const configured=state==="configured" || state==="paused";
    const hasSkill=["previous","installed"].includes(integrations[host]);
    const row=node("div","","assistant-row");
    const copy=node("div","");
    const subtitle=state==="paused" ? "Paused in Claude Code" :
      state==="disabled" ? "Hooks are disabled in Claude Code" :
      state==="unavailable" ? "Check the original assistant settings" :
      configured ? "Configured" : state==="off" ? (hasSkill ? "Instructions only" : "Off") :
        reading || !integrations[host] ? "Checking settings…" : "Settings unavailable";
    const outcome=configured && assistantOutcomes[connection.result];
    const title=node("div","","assistant-name");
    title.append(node("strong",name),node("span",subtitle));
    copy.append(title);
    if (state==="configured") {
      if (outcome) {
        const status=node("p",outcome+" · "+stamp(connection.date));
        status.dataset.warning=String(!["checked","test"].includes(connection.result));
        copy.append(status);
      } else copy.append(node("p","Restart "+name+". Open /hooks and approve Mac Scanner if prompted."));
    }
    const action=changing?.host===host ? "Waiting…" : configured ? "Turn off…" : "Set up…";
    const button=control(action,()=>{
      requestCare("connectAssistant",{host,enabled:!configured},"Checking the assistant settings…",name+" automatic checks");
      renderAssistantConnections();
    },configured ? "secondary" : "care-primary");
    button.id="assistant-"+host;
    button.setAttribute("aria-label",action+" "+name+" automatic skill checks");
    button.disabled=reading || !!changing || !(configured || state==="off");
    row.dataset.configured=String(state==="configured");
    row.append(copy,button);
    box.append(row);
  }
  if (Object.values(integrations.connections || {}).some(v=>v.state==="configured")) {
    const check=node("details","","assistant-test");
    check.open=!!expanded;
    const prompt=node("p","Ask the assistant to run ");
    prompt.append(node("code","echo mac-scanner-check"),document.createTextNode(" in its shell. Mac Scanner should stop this harmless command. Click Refresh to see “Test received”. If it runs normally, check /hooks in that assistant."));
    const summary=node("summary","Test the connection");
    summary.id="assistant-test";
    check.append(summary,prompt);
    box.append(check);
  }
  box.dataset.returnTo=active && el(active)?.disabled ? active : "";
  if (active) el(active)?.focus({preventScroll:true});
}
window.addEventListener("focus",()=>{
  if (!el("care").hidden && careTab==="skills") refreshConnections();
});
function renderSkillChecks(box) {
  protectionPanel(box,["aiAudit","aiSelection"],"Skills & permissions",
    "Review Claude, Codex, Cursor, Copilot, Gemini, Windsurf and other AI tools on this Mac, or check a file, folder or link once.",
    "Check installed AI tools each minute. Close the window to keep watching. Quit to stop.");
  const jump=control("Check a skill link",focusSkillForm,"secondary");
  jump.id="skill-jump";
  el("aiSelection-action").after(jump);
  const downloads=node("p","");
  downloads.id="incoming-status";
  el("aiAudit-watch").previousElementSibling.append(downloads);
  updateIncomingStatus();
  el("aiAudit-result").before(assistantPanel());
  const heading=node("h2","Check before installing");
  heading.id="skill-heading";
  box.append(heading,node("p","Paste a public skills.sh link, GitHub skill folder, Markdown file or ZIP. Rankings can be faked.","meta"));
  const form = node("form","","review-card skill-form");
  const url = document.createElement("input");
  url.type = "url";
  url.autocomplete = "off";
  url.required = true;
  url.spellcheck = false;
  url.id = "skill-link";
  url.placeholder = "https://skills.sh/…";
  url.value = skillURL;
  url.setAttribute("aria-label","Public HTTPS URL");
  const submit = node("button","Check URL","care-primary");
  const pkgLabel = node("label","","select-row"), pkg = document.createElement("input");
  pkg.type = "checkbox";
  pkg.checked = skillPackage;
  pkg.onchange = () => { manualPackage = skillPackage = pkg.checked; updateSkillSubmit(); };
  const pkgText=document.createTextNode("");
  pkgLabel.append(pkg,pkgText);
  const hint=node("p","Directory links are for review only. Nothing will be installed or saved.","skill-notice");
  hint.id="skill-notice";
  function syncPackage() {
    const changed=skillURL!==url.value;
    skillURL = url.value;
    let whole = false, directory = false;
    try {
      const parsed = new URL(url.value);
      const host=parsed.hostname.replace(/\.+$/,"");
      directory = ["skills.sh","www.skills.sh"].includes(host);
      whole = ["github.com","raw.githubusercontent.com"].includes(host) &&
        (decodeURIComponent(parsed.pathname).endsWith("/SKILL.md") || parsed.pathname.includes("/tree/"));
    } catch { /* Wait for a complete URL. */ }
    pkg.disabled=directory;
    pkgText.data=directory ? "Check the entire skill and its helpers" : "Check the entire skill package (requires SKILL.md)";
    hint.hidden=!directory;
    if (directory) url.setAttribute("aria-describedby",hint.id);
    else url.removeAttribute("aria-describedby");
    pkg.checked = skillPackage = directory || (changed ? whole || manualPackage : skillPackage);
  }
  syncPackage();
  url.oninput = () => {
    syncPackage();
    updateSkillSubmit();
  };
  form.onsubmit = event => {
    event.preventDefault();
    let source;
    try { source = new URL(url.value); } catch { error("Enter a public HTTPS URL."); return; }
    if (source.protocol !== "https:" || source.username || source.password) { error("Enter a public HTTPS URL without credentials."); return; }
    const label = skillLinkLabel(source);
    syncPackage();
    requestCare("skillCheck",{url:url.value,package:pkg.checked},"Checking the source for " + label + "…",label);
    updateSkillSubmit();
  };
  const entry = node("div","","skill-entry");
  entry.append(url,submit);
  form.append(entry,pkgLabel,hint);
  const source = node("p",ruleStatus,"meta");
  source.id = "skill-rule-status";
  const advisory = node("p",indicatorStatus,"meta");
  advisory.id = "skill-indicators";
  form.append(source,advisory);
  const results = node("div","");
  results.id = "preflight-results";
  const actions = node("div","","row-actions");
  actions.id = "integrations";
  box.append(form,results,node("h2","Assistant instructions"),
    node("p","These optional instructions teach your assistant how to request a checked copy. Start a new session after installing them. Use Automatic skill checks above for supported requests to pause on their own.","meta"),
    actions,node("p","Mac Scanner discards the private copy unless you request a checked copy. A directory listing never authorizes an install.","meta"));
  renderIntegrations();
  updateSkillSubmit();
  renderPreflightResults();
}
function updateSkillSubmit() {
  const button = document.querySelector(".skill-form button");
  if (!button) return;
  const url = document.querySelector(".skill-form input[type=url]").value;
  const pkg = document.querySelector(".skill-form input[type=checkbox]").checked;
  const duplicate = [...careJobs.values()].some(j => j.op === "skillCheck" && j.url === url && j.package === pkg);
  button.disabled = duplicate;
  button.textContent = duplicate ? "Checking…" : "Check URL";
}
function renderIntegrations() {
  renderAssistantConnections();
  const actions = el("integrations");
  if (!actions) return;
  actions.replaceChildren();
  for (const [host,name] of [["claude","Claude Code"],["codex","Codex"]]) {
    const status = integrations[host];
    if (status === "installed") actions.append(node("span",name + " · Installed","integration-ready"));
    else if (status === "previous") actions.append(node("span",name + " · Earlier instructions. Link checks use the latest installed scanner. Check bulk updates one at a time.","meta"));
    else if (status === "different") actions.append(node("span",name + " · Existing custom skill","meta"));
    else if (status !== "available") actions.append(node("span",name + (status ? " · Folder unavailable" : " · Checking installation…"),"meta"));
    else {
      const button = control("Install for "+name,()=>{
        requestCare("installIntegration",{host},"Installing the integration…","Install for "+name);
        renderIntegrations();
      });
      button.disabled = [...careJobs.values()].some(job => job.host === host);
      actions.append(button);
    }
  }
}
function packageLabel(item) {
  return item.name+(item.version ? " "+item.version : "")+" ("+(item.registry==="pypi" ? "PyPI" : "npm")+")";
}
function appendPackages(container,value) {
  if (!value.packageMatches?.length) return;
  const list=node("ul","","package-matches");
  for (const item of value.packageMatches) {
    const row=node("li","");
    row.append(node("bdi",packageLabel(item)));
    if (!item.version) row.append(document.createTextNode(" · No version specified in the report"));
    list.append(row);
  }
  if (value.morePackages) list.append(node("li","More packages matched. Check the entire file before using it."));
  container.append(list);
}
function skillReasons(reasons, lines) {
  const list=node("ul","");
  for (const reason of seriousFirst(reasons))
    list.append(adviceNode("li",checkReasons[reason] || reason.replace(/[-_]/g," "),lines?.[reason]));
  return list;
}
function skillMembers(card, members) {
  const review=members.filter(item=>item.reasons.length);
  const details=node("details","","package-files");
  details.open=review.length>0;
  details.append(node("summary","Checked files · "+members.length+(review.length ? " · "+review.length+" to review" : "")));
  const list=node("ol",""),more=control("Show more files",append,"text-button");
  let shown=0;
  function append() {
    for (const entry of members.slice(shown,shown+12)) {
      const item=node("li","");
      // The labels come from an untrusted package. Never interpret them as
      // HTML, commands or URLs, even in a finding with no matching rules.
      item.append(node("bdi",entry.name,"package-path"));
      if (entry.serious) item.append(" ",node("span","High concern","review-badge serious"));
      if (entry.reasons.length) item.append(skillReasons(entry.reasons,entry.lines));
      else item.append(node("span","No matching rule","meta"));
      list.append(item);
      shown++;
    }
    more.hidden=shown>=members.length;
    more.textContent="Show more files · "+(members.length-shown)+" remaining";
  }
  append();
  details.append(list,more);
  card.append(details);
}
function renderPreflightResults() {
  const results = el("preflight-results");
  if (!results) return;
  results.replaceChildren();
  for (const {id,label,value} of preflightResults) {
    const card = node("div","","review-card skill-result");
    card.id = "skill-" + id;
    card.tabIndex = -1;
    const verdict = value.verdict;
    card.dataset.verdict = verdict;
    const heading = node("div","","skill-verdict");
    const mark = node("span",verdict === "no_known_matches" ? "" : "!","mark");
    mark.dataset.outcome = verdict === "no_known_matches" ? "clear" : verdict === "blocked" ? "detected" : "partial";
    mark.setAttribute("aria-hidden","true");
    const originBlocked=value.reasons.includes("reported-skill-source");
    const directory=value.reasons.includes("confirm-skill-publisher");
    const onlyPublisher=directory && value.reasons.length===1;
    const warning=skillSignal(value.reasons);
    const title=originBlocked ? "Source blocked" : onlyPublisher ? "Confirm the publisher" :
      warning && verdict==="review_required" ? "Wait before installing" : verdicts[verdict];
    heading.append(mark,node("strong",title),node("span",label,"meta"));
    card.append(heading);
    const serious = value.reasons.some(reason => seriousReasons.has(reason));
    if (serious) card.dataset.serious = "true";
    if (warning) card.append(node("p",checkReasons[warning],"skill-next"));
    else if (verdict === "review_required" && !onlyPublisher) card.append(node("p",serious ?
      "We found signs of high concern. Don’t install this unless you can explain every flagged line." :
      "Hold off on installing until you’ve reviewed these findings."));
    if (onlyPublisher) card.append(node("p",checkReasons["confirm-skill-publisher"],"skill-next"));
    if (verdict === "incomplete") card.append(node("p","The check stopped before it could verify this download."));
    appendPackages(card,value);
    if (value.indicators && value.indicators.status!=="current") card.append(node("p",advisorySummary(value.indicators),"report-warning"));
    const files=value.scope==="archive" ? value.members : null;
    const explained=new Set(files?.flatMap(entry=>entry.reasons));
    const other=value.reasons.filter(reason=>!explained.has(reason) && reason!==warning && !onlyPublisher);
    if (other.length) card.append(skillReasons(other,value.scope==="document" ? value.members?.[0]?.lines : null));
    if (value.scope) {
      if (files?.length) skillMembers(card,files);
      else if (value.scope==="document" && value.members?.length===1) {
        const scope=node("p","Checked ","meta");
        scope.append(node("bdi",value.members[0].name,"package-path"),document.createTextNode(" only. Linked files need a separate check."));
        card.append(scope);
      } else {
        const scope = value.scope === "document" ? "Checked this document only. Linked files need a separate check." :
          "Checked " + value.files + (value.files === 1 ? " file in the package." : " files in the package.");
        card.append(node("p",scope,"meta"));
      }
    }
    if (value.source) {
      const source=value.source;
      const origin=source.repository ? "GitHub repository · "+source.repository : "Requested from "+source.requested;
      card.append(node("p",origin+" · Publisher unknown","meta"));
      if (source.directory) card.append(node("p","Directory review only. Nothing installed or saved.","meta"));
      if (source.hosts?.some(host=>host!==source.requested)) {
        card.append(node("p","Download also used "+source.hosts.filter(host=>host!==source.requested).join(", "),"meta"));
      }
    }
    if (value.sha256) {
      const details = node("details","");
      details.append(node("summary","Verification details"),node("p","AI rules v"+value.rule_version+" · ClamAV daily "+(value.definitions?.daily || "unavailable"),"meta"),
        node("p","SHA-256 · "+value.sha256,"path-detail"));
      if (value.indicators?.status==="current") details.append(node("p",advisorySummary(value.indicators),"meta"));
      if (value.source?.tree) details.append(node("p","GitHub tree · "+value.source.tree,"path-detail"));
      card.append(details);
    } else if (value.indicators?.status==="current") card.append(node("p",advisorySummary(value.indicators),"meta"));
    if (onlyPublisher) {
      card.append(control("Enter publisher link",()=>{
        focusSkillForm();
        el("skill-link").select();
      },"text-button"));
    } else if (warning?.startsWith("reported-skill-")) {
      card.append(control("Check installed skills",()=>{
        const action=el("aiAudit-action");
        action.focus({preventScroll:true});
        action.scrollIntoView({block:"center"});
        runLocalCheck("aiAudit");
      },"secondary"));
    }
    results.append(card);
  }
}
function renderUpdates() {
  const box = el("app-updates");
  if (!box) return;
  box.replaceChildren(node("h2","App updates"),
    operationButton("Check Homebrew updates","updates",startUpdateCheck));
  if (latestUpdateIssue) box.append(node("p",latestUpdateIssue,"meta"));
  if (careUpdates) {
    box.append(node("p","Checked "+stamp(careUpdates.time),"meta"));
    listRows(box,"Available cask updates",careUpdates.items);
  }
  links(box,[["Open App Store updates","store"],["Open Software Update","system"]]);
}
function receiveJob(e) {
  const job = careJobs.get(e.op);
  if (e.event === "careProgress") {
    if (job && !job.cancelling) { job.message = e.message; paintFeedback(); }
    return;
  }
  careJobs.delete(e.op);
  if (e.op === "integrations") {
    integrations = e.event === "careData" ? e.value : {claude:"unavailable",codex:"unavailable"};
    renderIntegrations();
    refreshControls();
    return;
  }
  if (e.op === "ruleRefresh") {
    ruleStatus = e.event === "careError" ? "AI rule update unavailable. Retrying in 15 minutes or with the next URL check." :
      "AI rules v" + e.value.version + " · Checked " + stamp(e.value.checked);
    el("rules-note").textContent = ruleStatus;
    el("rules-note").dataset.warning = String(e.event === "careError");
    if (el("skill-rule-status")) el("skill-rule-status").textContent = ruleStatus;
    paintFeedback();
    refreshControls();
    return;
  }
  if (e.event === "careError") {
    jobIssues.set(job?.tab || careTab,e.message);
    if (e.op === "updates") { latestUpdateIssue = e.message; renderUpdates(); }
    el("announce").textContent = e.message;
  } else {
    const v = e.value;
    if (e.op === "overview") {
      careLoaded = true;
      if (!job || job.revisions.vault === revisions.vault) careVault = v.vault;
      if (!job || job.revisions.review === revisions.review) careReview = v.review;
      if (!job || job.revisions.updates === revisions.updates) careUpdates = v.updates;
      if (v.disk) { overview.disk = v.disk; renderOverview(); }
      if (!storageMap && v.storage && !careJobs.has("storage")) { storageMap = v.storage; resetStorageSelection(); }
      if (v.notices?.length) jobIssues.set(job?.tab || careTab,v.notices.join(" "));
    }
    if (e.op === "combined" || e.op === "inventory") {
      ++revisions.review;
      selectedItems.clear();
      careReview = e.op === "combined" ? v.review : v;
      if (e.op === "combined") careMetrics = v.performance;
    }
    if (e.op === "storage") {
      storageMap = v;
      overview.disk = v.disk || {total:v.total,free:v.free};
      resetStorageSelection();
      el("announce").textContent = "Storage check finished. "+diskText(availableSpace(overview.disk))+" available.";
      renderOverview();
    }
    if (e.op === "performance") careMetrics = v;
    if (e.op === "updates") {
      ++revisions.updates;
      careUpdates = v;
      latestUpdateIssue = "";
      renderUpdates();
      const count = v.items.length;
      el("announce").textContent = count ? count + " Homebrew updates available." : "Homebrew apps are up to date.";
    }
    if (!el("care").hidden && (e.op === "overview" && !["skills","startup"].includes(careTab) ||
        e.op === "performance" && careTab === "performance" || e.op === "storage" && careTab === "storage" ||
        ["combined","inventory"].includes(e.op) && reviewTabs.includes(careTab))) renderCare();
  }
  if (e.op === "overview" && job && job.revisions.vault !== revisions.vault && !el("care").hidden && careTab === "vault") {
    requestCare("overview", {}, "Reading quarantine…");
  }
  paintFeedback();
  refreshControls();
}
const activeFeeds=new Set(),feedStatus=new Map();
function advisorySummary(value) {
  if (!value?.version) return "AI package reports unavailable. Local instruction checks still work.";
  const last=value.checked ? " · Checked "+stamp(value.checked) : "";
  const warning=value.expired ? "Expired · " : value.status!=="current" ? "Update needed · " : "";
  return warning+"threat.cafe v"+value.version+" · "+value.count.toLocaleString()+(value.count===1 ? " file signature" : " file signatures")+last;
}
function showIndicators(value) {
  const warning=value?.status!=="current";
  indicatorStatus=advisorySummary(value)+(warning ? " Retrying in 15 minutes." : "");
  el("indicators-note").textContent=indicatorStatus+" · Filtered reports, CC BY 4.0";
  el("indicators-note").dataset.warning=String(warning);
  if (el("skill-indicators")) el("skill-indicators").textContent=indicatorStatus;
}
function protectionProgress(event) {
  if (event.event==="careProgress") {
    activeFeeds.add(event.op);
  } else {
    activeFeeds.delete(event.op);
    feedStatus.set(event.op,event.event==="careError" ? "retry" : event.value?.status || "current");
  }
  displayRefreshStatus();
}
function aiUpdateDelayed() {
  return ["ruleRefresh","indicatorRefresh"].some(op=>feedStatus.get(op)==="retry");
}
function displayRefreshStatus() {
  const button=el("refresh-protection"), status=el("refresh-status");
  const states=[...feedStatus.values()];
  const aiFailed=aiUpdateDelayed();
  el("feed-alert").hidden=!aiFailed;
  el("feed-alert").textContent=aiFailed ? "AI update incomplete · Will retry" : "";
  button.disabled=activeFeeds.size>0;
  status.dataset.warning=String(!button.disabled && states.includes("retry"));
  status.textContent=button.disabled ? "Checking for protection updates…" :
    aiFailed && feedStatus.get("definitionRefresh")==="current" ? "AI update delayed. Mac Scanner will retry." :
    states.includes("retry") ? "Update incomplete. Mac Scanner will retry." :
    states.includes("busy") ? "Another check is running. Retrying shortly." :
    states.includes("first") ? "Download definitions here or start a scan." :
    "Refreshes every six hours";
}
el("refresh-protection").onclick=()=>send("care",{op:"refreshProtection"});
function receiveCare(e) {
  if (e.op==="secureDownload") { receiveDownloadCheck(e); return; }
  if (["definitionRefresh","ruleRefresh","indicatorRefresh"].includes(e.op)) {
    protectionProgress(e);
    if (e.op==="indicatorRefresh") {
      if (e.event!=="careProgress") showIndicators(e.value);
      return;
    }
    if (e.op==="definitionRefresh") return;
  }
  if (e.op==="beforeOpening") { receiveFileCheck(e); return; }
  if (Object.hasOwn(securityChecks,e.op)) { receiveSecurity(e); return; }
  if (Object.hasOwn(jobLabels,e.op)) { receiveJob(e); return; }
  if (e.event === "careNotice") { error(e.message); return; }
  const job = careJobs.get(e.requestID);
  if (!job) return;
  if (e.event === "careProgress") {
    if (job.cancelling) return;
    job.message = job.op === "skillCheck" ? job.label + " · " + e.message : e.message;
    paintFeedback();
    return;
  }
  careJobs.delete(e.requestID);
  let message = e.message || "";
  let preflight;
  if (job.op === "skillCheck") updateSkillSubmit();
  if (job.op==="connectAssistant") {
    if (e.connection) {
      integrations.connections={...integrations.connections,[job.host]:e.connection};
      renderAssistantConnections();
    } else if (e.event==="careError") refreshConnections();
    else renderAssistantConnections();
  }
  if (job.op==="aiQuarantine" && e.aiMoved) {
    ++revisions.vault;
    requestCare("overview",{},"Refreshing Quarantine…");
    runLocalCheck("aiAudit");
  }
  if (job.op === "installIntegration") {
    if (e.event === "careIdle") integrations[job.host] = "installed";
    renderIntegrations();
  }
  if (e.event === "carePreflight") {
    message = verdicts[e.value.verdict];
    preflight = {id:e.requestID, label:job.label, value:e.value, unread:el("care").hidden || careTab !== "skills"};
    preflightResults.unshift(preflight);
    if (preflightResults.length > 20) preflightResults.pop();
    if (e.value.indicators?.status==="current" && !e.value.reasons?.includes("indicators_unavailable")) {
      feedStatus.set("indicatorRefresh","current");
      showIndicators(e.value.indicators);
      displayRefreshStatus();
    }
    if (e.value.rule_version) {
      feedStatus.set("ruleRefresh","current");
      displayRefreshStatus();
      ruleStatus = "AI rules v" + e.value.rule_version + " · Checked " + stamp(new Date().toISOString());
      el("rules-note").textContent = ruleStatus;
      el("rules-note").dataset.warning = "false";
      if (el("skill-rule-status")) el("skill-rule-status").textContent = ruleStatus;
    }
    send("definitionHealth");
    renderPreflightResults();
  }
  if (e.event === "careError" && (job.reportID || job.tab === "vault")) send("history");
  if (e.event === "careBatch") {
    for (const id of e.value.moved) {
      const source=storageMap?.items.some(item=>item.id===id) ? "space" : "catalog";
      completedActions.set(refKey({source,id}),"Moved to Trash");
      selectedItems.delete(id);
    }
    message = e.value.moved.length + " moved to Trash." + (e.value.failed.length ? " " + e.value.failed.length + " could not be moved." : "");
    if (e.value.failed.length) message += " " + e.value.failed.map(f=>f.path+" · "+f.reason).join("\n");
  }
  if (e.event === "careApplied") {
    const key = refKey(e.ref);
    message = {trash:"Moved to Trash",uninstall:"App moved to Trash",quarantine:"Quarantined",erase:"Deleted",restore:"Restored",upgrade:"Updated",evict:"Local download removed"}[e.operation];
    completedActions.set(key,message);
    if (e.ref.source === "catalog") selectedItems.delete(e.ref.id);
    if (["vault","finding"].includes(e.ref.source)) send("history");
    if (["quarantine","erase","restore"].includes(e.operation)) {
      ++revisions.vault;
      if (e.ref.source === "vault") careVault = careVault.filter(v => v.id !== e.ref.id);
      if (!el("care").hidden && careTab === "vault") requestCare("overview",{},"Reading quarantine…");
    }
    if (e.ref.source === "finding" && !el("results").hidden && visibleReport?.id === e.ref.id) send("report",{id:e.ref.id});
  }
  if (message) {
    if (e.event !== "carePreflight") jobIssues.set(job.owner,message);
    recentActions.unshift({label:job.label + " · " + message, preflight});
    recentActions.length = Math.min(recentActions.length, 4);
    el("announce").textContent = message;
  }
  if ((e.event === "careApplied" || e.event === "careBatch") && !el("care").hidden && (job.tab === careTab || careTab === "vault")) renderCare();
  paintFeedback();
  refreshControls();
  if (preflight && !preflight.unread && focusedJob===job.requestID) {
    // A background check must not pull someone away from a different task or URL.
    const input=document.querySelector(".skill-entry input");
    const position=input?.getBoundingClientRect();
    if (input?.value===job.url && position?.top>0 && position.bottom<=innerHeight &&
        document.querySelector(".skill-form input[type=checkbox]").checked===job.package)
      el("skill-"+job.requestID)?.scrollIntoView({block:"nearest"});
  }
}
for (const button of document.querySelectorAll("[data-destination]")) {
  const route = button.dataset.destination;
  button.onclick = () => {
    if (route === "overview") openOverview();
    else if (route === "scan") openScanner();
    else if (route === "history") showHistory();
    else goCare(route);
  };
}
el("back-care").onclick=openScanner;
el("stop-review").onclick = () => {
  const key = el("stop-review").dataset.job;
  const job = careJobs.get(key);
  const skill = job?.op === "skillCheck";
  if (job && send("care",{op:skill ? "cancelSkill" : "cancelReview",review:key})) {
    job.cancelling = true;
    job.message = skill ? "Stopping the skill check…" : "Waiting for the review to stop.";
    paintFeedback();
    refreshActivity();
  }
};
