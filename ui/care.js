"use strict";
const careTabs = {"review":"Mac care","cleanup":"Cleanup","storage":"Storage","apps":"Applications","performance":"Performance","vault":"Quarantine"};
let combinedScanPending = false, latestUpdateIssue = "";
let careTab = "review", careReview = null, careVault = [], careUpdates = null, careMetrics = null, careBusy = false;
let careLoaded = false;
let schedule = {}, careTimer, careStarted;
let cancellingReview = false;
function updateSchedule(value) {
  schedule = value;
  if (!el("care").hidden && careTab === "review") renderCare();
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
window.addEventListener("focus", () => { if (!el("care").hidden && careTab === "review") send("scheduleStatus"); });
const completedActions = new Map();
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
function lockCare(value, message="", cancellable=false) {
  const wasBusy = careBusy;
  careBusy = value;
  const feedback = el("care-feedback");
  const target = el("results").hidden ? el("care-content") : el("result-counts");
  target.before(feedback);
  feedback.hidden = !message;
  feedback.classList.toggle("busy", value);
  el("care-status").textContent = message;
  el("care-content").setAttribute("aria-busy",String(value));
  el("stop-review").hidden = !cancellable;
  for (const b of document.querySelectorAll("#care-content button, [data-destination], #back-care, #back-results, #start, .remedy")) b.disabled = value || active;
  if (value && !wasBusy) {
    careStarted = performance.now();
    const tick = () => el("care-elapsed").textContent = elapsedText(Math.floor((performance.now() - careStarted) / 1000));
    tick();
    careTimer = window.setInterval(tick, 1000);
    setActivity("Working", true);
  } else if (!value) {
    window.clearInterval(careTimer);
    cancellingReview = false;
    el("stop-review").disabled = false;
    el("stop-review").textContent = "Cancel review";
    if (!active) setActivity("Idle", false);
  }
  el("care-elapsed").hidden = !value;
}
function requestCare(op, extra={}, message="Working…") {
  if (careBusy) return;
  error("");
  if (send("care",{op,...extra})) {
    const review = ["inventory","combined"].includes(op);
    lockCare(true,message,review);
    if (review) setActivity("Review running", true);
    if (op === "updates") setActivity("Checking updates", true);
  }
}
function careAction(label, ref, operation) {
  const key=[ref.source,ref.id,ref.index].join("/");
  if (completedActions.has(key)) return node("span",completedActions.get(key),"meta");
  const b=control(label,()=>requestCare("act",{ref,operation},"Preparing your confirmation…"),"text-button remedy");
  b.dataset.ref=key;
  return b;
}
function goCare(tab="review") {
  if (active || careBusy) return;
  const entering = el("care").hidden;
  careTab = tab;
  showScreen("care");
  lockCare(false);
  renderCare();
  el("care-title").focus();
  if (tab === "performance") requestCare("performance", {}, "Measuring current activity…");
  else if (entering || !careLoaded || tab === "vault") requestCare("overview", {}, "Reading your saved review…");
}
function listRows(box, title, rows, countLabel=true) {
  const section=node("details","","care-group");
  const header=node("summary",title + (countLabel ? " · " + rows.length : ""));
  section.append(header);
  if (!rows.length) section.append(node("p","No items in this review.","meta"));
  const selected = new Set();
  const bulk = rows.length && rows.every(item=>["junk","duplicate"].includes(item.kind));
  let apply;
  if (bulk) {
    apply=control("Review selected files…",()=>requestCare("batch",{refs:[...selected].map(id=>({source:"catalog",id}))},"Checking selected files…"));
    apply.hidden=true; section.append(apply);
  }
  for (const item of rows) {
    const row=node("div","","detail");
    if (bulk && !completedActions.has(["catalog",item.id,undefined].join("/"))) {
      const label=node("label","","select-row"), check=document.createElement("input");
      check.type="checkbox";
      check.onchange=()=>{if(check.checked) selected.add(item.id);else selected.delete(item.id);apply.hidden=!selected.size;apply.textContent="Review "+selected.size+" selected…";};
      label.append(check,node("strong",item.name));row.append(label);
    } else row.append(node("strong",item.name || item.path));
    row.append(node("div",item.reason,"meta"));
    if (item.path && item.name) row.append(node("div",item.path,"detail-path"));
    if (item.bytes !== undefined && !["app","app-cache","app-data"].includes(item.kind)) row.append(node("span",sizeText(item.bytes),"meta"));
    const actions=node("div","","row-actions");
    const ref={source:item.kind==="update"?"updates":"catalog",id:item.id};
    if (item.kind!=="update") actions.append(control(["similar","duplicate"].includes(item.kind)?"Show both in Finder":"Show in Finder",()=>requestCare("locate",{ref},"Locating item…"),"text-button"));
    if (item.kind==="app") actions.append(careAction("Uninstall…",ref,"uninstall"));
    else if (item.kind==="update") actions.append(careAction("Update…",ref,"upgrade"));
    else if (item.kind==="icloud") actions.append(careAction("Remove local download…",ref,"evict"));
    else if (!["cloud","similar"].includes(item.kind)) actions.append(careAction("Move to Trash…",ref,"trash"));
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
  if(careTab==="review") {
    const hero=node("div","","care-hero"), copy=node("div","");
    copy.append(node("p","Review cleanup, storage, performance, and Homebrew updates, then run a quick malware scan.","intro"),
      control("Review my Mac",()=>requestCare("combined",{},"Reviewing files, apps, activity, and updates. A quick malware scan follows…"),"care-primary"));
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
    box.append(control("Uninstall Mac Scanner…",()=>requestCare("uninstallSelf",{},"Preparing your confirmation…"),"text-button uninstall-self"));
  } else if(careTab==="vault") {
    box.append(node("p","Isolated files stay here until you restore or permanently delete them.","intro"));
    if (!careVault.length && careLoaded) {
      const empty = node("div", "", "empty-state");
      empty.append(node("strong", "Quarantine is empty."), node("p", "When a scan flags a file, open its report to review the match and quarantine it.", "meta"),
        control("Open scan history", showHistory, "secondary"));
      box.append(empty);
    }
    for(const v of careVault) {
      const r=node("div","","detail");r.append(node("strong",v.reason),node("div",v.path),node("span",stamp(v.time)+" · "+sizeText(v.bytes),"meta"));
      const actions=node("div","","row-actions"),ref={source:"vault",id:v.id};
      if (v.notice) r.append(node("p",v.notice,"meta"));
      if (!v.blocked) {
        actions.append(careAction(v.interrupted?"Finish restore…":"Restore…",ref,"restore"));
        if (!v.interrupted) actions.append(careAction("Delete permanently…",ref,"erase"));
      }
      r.append(actions);box.append(r);
    }
  } else if(careTab==="performance") {
    box.append(node("p","Inspect disk space, CPU use, memory, and running apps.","intro"),control("Refresh activity",()=>requestCare("performance",{},"Measuring current activity…")));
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
    const descriptions={cleanup:"Review user cache and log files last modified over 30 days ago.",storage:"Review large files, older items and byte-identical copies. Cloud entries open in Finder for provider-specific controls.",apps:"Uninstall an app, review its matching data, or check for updates."};
    box.append(node("p",descriptions[careTab],"intro"));
    const reviewCard = node("div", "", "review-card");
    reviewCard.append(node("h2", "File and app review"),
      node("p", "One review finds items for Cleanup, Storage, and Applications. You choose what to remove.", "meta"),
      control(careReview ? "Refresh file review" : "Review files and apps",
        () => requestCare("inventory", {}, "Starting the file and app review…"), "care-primary"));
    box.append(reviewCard);
    if(careReview) {
      box.append(node("p","Reviewed "+stamp(careReview.time)+" · Up to 120 items per group","meta"));
      const w=careReview.warnings;
      if(w.inaccessible || w.comparison_limit || w.photo_limit) box.append(node("p",[w.inaccessible? w.inaccessible+" inaccessible or changed items":"",w.comparison_limit?"Duplicate comparison reached its work limit":"",w.photo_limit?"Photo comparison limited to 800 images":""].filter(Boolean).join(" · "),"meta"));
      const g=careReview.groups;
      if(careTab==="cleanup") listRows(box,"Cache and log files",g.cleanup);
      if(careTab==="storage" && careReview.usage) {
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
      box.append(node("h2","App updates"),control("Check Homebrew updates",()=>requestCare("updates",{},"Refreshing Homebrew and checking installed casks…")));
      if(careUpdates) { box.append(node("p","Checked "+stamp(careUpdates.time),"meta"));listRows(box,"Available cask updates",careUpdates.items); }
      links(box,[["Open App Store updates","store"],["Open Software Update","system"]]);
    }
  }
  lockCare(careBusy,el("care-status").textContent,!el("stop-review").hidden);
}
function receiveCare(e) {
  if (e.event === "careProgress") {
    if (careBusy && !cancellingReview) el("care-status").textContent = e.message;
    return;
  }
  if(e.event==="careNotice"){error(e.message);return;}
  lockCare(false);
  if(e.event==="careError") { error(e.message); return; }
  if(e.event==="careIdle") { lockCare(false,e.message || ""); return; }
  if(e.event==="careBatch") {
    for(const id of e.value.moved) completedActions.set(["catalog",id,undefined].join("/"),"Moved to Trash");
    renderCare();
    lockCare(false,e.value.moved.length+" moved to Trash. "+e.value.failed.length+" could not be moved.");
    if(e.value.failed.length) error(e.value.failed.map(f=>f.path+" · "+f.reason).join("\n"));
    return;
  }
  if(e.event==="careApplied") {
    careVault=e.value.vault;
    const k=[e.ref.source,e.ref.id,e.ref.index].join("/");
    const label={trash:"Moved to Trash",uninstall:"App moved to Trash",quarantine:"Quarantined",erase:"Deleted",restore:"Restored",upgrade:"Updated",evict:"Local download removed"}[e.operation];
    completedActions.set(k,label);
    for(const b of [...document.querySelectorAll("[data-ref]")].filter(b=>b.dataset.ref===k)) b.replaceWith(node("span",label,"meta"));
    if (e.ref.source === "finding" && !el("results").hidden && visibleReport?.id === e.ref.id) {
      send("report",{id:e.ref.id});
    }
    renderCare(); el("announce").textContent=label; lockCare(false,label);
    return;
  }
  const v=e.value;
  if(e.op==="overview"){ careLoaded=true; careVault=v.vault;careReview=v.review;careUpdates=v.updates; if(v.notices?.length) lockCare(false,v.notices.join(" ")); }
  if(e.op==="combined"){ careReview=v.review; careMetrics=v.performance; careUpdates=v.updates; latestUpdateIssue=v.update_issue; combinedScanPending=true; }
  if(e.op==="inventory") careReview=v;
  if(e.op==="performance") careMetrics=v;
  if(e.op==="updates"){careUpdates=v;latestUpdateIssue="";}
  renderCare();
}
for (const button of document.querySelectorAll("[data-destination]")) {
  const route = button.dataset.destination;
  button.onclick = () => {
    if (careBusy || active) return;
    if (route === "scan") openScanner();
    else if (route === "history") showHistory();
    else goCare(route);
  };
}
el("back-care").onclick=()=>{if(!careBusy){showScreen("home");el("start").focus();}};
el("stop-review").onclick = () => {
  if (send("care",{op:"cancelReview"})) {
    cancellingReview = true;
    el("stop-review").disabled = true;
    el("stop-review").textContent = "Cancelling…";
    el("care-status").textContent = "Waiting for the review to stop.";
    setActivity("Cancelling", true);
  }
};
showScreen("home");
if (window.webkit?.messageHandlers?.scanner) send("ready");
