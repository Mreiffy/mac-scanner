// Synthetic settings and reports in an isolated WebKit view. No native access.
(() => {
  "use strict";
  const q=id=>document.getElementById(id);
  const click=id=>q(id).click();
  const respond=(event,data)=>window.receiveScanner({event,...data});
  const title=()=>q("overview-title").textContent;
  const take=()=>window.requests.splice(0);
  let checks=0;
  function expect(ok,reason) {
    if (!ok) throw Error(reason);
    checks++;
  }
  expect(take().every(r=>["ready","scheduleStatus"].includes(r.action)),"Startup changed a setting");
  expect(!q("overview").hidden && q("overview-action").disabled,"Unconfirmed statuses looked ready");
  const checked=new Date().toISOString();
  const definitions={success:{checked},missing:[]};
  const report={id:"example",scope:"quick",state:"finished",checked:10,detections:0,skipped:0,
    finished:checked,links:0,findings:[],issues:[],roots:[],definitions:{checked,versions:{daily:"12345"}}};
  const app={daily:false,installed:"1.16.0",status:"never",eligible:false,onQuit:false};
  const review={checked:1,skipped:0,flagged:0,rows:[],finished:checked};
  respond("enginePolicy",{enabled:false});
  respond("history",{items:[]});
  respond("definitionHealth",{value:{missing:["daily"]}});
  respond("appUpdateStatus",app);
  respond("downloadStatus",{enabled:false,state:"starting"});
  respond("schedule",{enabled:false});
  respond("loginStatus",{enabled:false});
  respond("alertStatus",{requested:false,enabled:false});
  for (const op of ["aiAudit","startupAudit"]) respond("careProtection",{op,enabled:false});
  expect(title()==="Set up your Mac" && !q("overview-action").disabled,"Setup missing");
  const delayed={status:"retry",delay:900};
  const current={status:"current",version:1,count:20,checked};
  respond("careData",{op:"indicatorRefresh",value:delayed});
  expect(title()==="Set up your Mac" && q("summary-updates").textContent.includes("Before first scan") &&
    !q("feed-alert").hidden,"An AI feed delay blocked setup or hid missing definitions");
  respond("careData",{op:"indicatorRefresh",value:current});
  click("overview-action");
  expect(q("guided-setup").open && document.activeElement===q("setup-title"),"Dialog focus");
  expect(getComputedStyle(q("guided-setup")).opacity==="1" && q("setup-enable").offsetWidth>0,
    "The consent dialog must be visible even if WebKit suspends animations");
  click("setup-cancel");
  expect(!q("guided-setup").open && !take().length,"Cancel sent a request");
  click("more-tools");
  expect(q("more-tools").getAttribute("aria-expanded")==="true","More tools did not open");
  click("advanced-mode");
  expect(!q("home").hidden && q("advanced-mode").getAttribute("aria-pressed")==="true","Advanced view");
  click("inspect-engine");
  expect(document.activeElement===q("keep-ready") && q("keep-ready").getAttribute("aria-checked")==="false",
    "Engine link changed the memory policy");
  click("simple-mode");
  const modes=take();
  expect(!q("overview").hidden && modes.length===2 && modes.every(r=>r.action==="interfaceMode") &&
    modes[0].advanced && !modes[1].advanced,"View settings affected protection");
  respond("interfaceMode",{advanced:true});
  expect(!q("home").hidden && !take().length,"View restoration sent a request");
  click("simple-mode");
  take();
  click("overview-action");
  click("setup-enable");
  click("setup-enable");
  const actions=take();
  expect(actions.length===8 && actions.filter(r=>r.enabled===true).length===7,"Consent should enable each check once");
  expect(["watchDownloads","openAtLogin","schedule","protectionAlerts"].every(key=>actions.some(r=>r.action===key)),"Missing switch");
  expect(["aiAudit","startupAudit"].every(op=>actions.some(r=>r.op==="watchProtection" && r.review===op)),"Missing watch");
  expect(actions.some(r=>r.action==="appUpdate" && r.op==="daily") &&
    actions.some(r=>r.action==="start" && r.scope==="quick"),"Wrong update or scan policy");
  expect(!actions.some(r=>r.op==="onQuit" || r.action==="keepReady"),"Installation or memory preferences changed");
  expect(q("overview-action").disabled,"Premature setup acknowledgement");
  respond("downloadStatus",{enabled:true,state:"denied"});
  respond("loginStatus",{enabled:false,approval:true});
  respond("schedule",{enabled:false,requested:true});
  respond("alertStatus",{requested:true,enabled:false});
  respond("appUpdateStatus",{...app,daily:true});
  for (const op of ["aiAudit","startupAudit"]) {
    respond("careProtection",{op,enabled:true});
    respond("careData",{op,value:review});
  }
  respond("scanStarted",{id:"scan",scope:"quick"});
  expect(!q("working").hidden && !q("check-notice").hidden,"Missing permission notice during scan");
  click("advanced-mode");
  click("simple-mode");
  expect(!q("working").hidden && take().every(r=>r.action==="interfaceMode"),"Mode interrupted a scan");
  click("check-notice");
  expect(title()==="Allow Downloads access" && q("watch-downloads").textContent==="Paused","Denied access shown as on");
  click("overview-action");
  expect(take().some(r=>r.op==="open" && r.destination==="downloads"),"Missing Downloads settings link");
  respond("downloadStatus",{enabled:true,state:"ready"});
  expect(title()==="Allow login items" && !q("login-help").hidden,"Missing login approval");
  respond("loginStatus",{enabled:true});
  expect(title()==="Check login settings" && !q("daily-help").hidden,"Registration failure lost");
  respond("schedule",{enabled:true,requested:true});
  expect(title()==="Allow notifications" && !q("alerts-help").hidden,"Notification denial lost");
  respond("alertStatus",{requested:true,enabled:true});
  expect(q("check-notice").hidden && title()==="Checks in progress","Permissions did not recover");
  click("quick-now");
  expect(!q("working").hidden && !take().some(r=>r.action==="start"),"Duplicate scan requested");
  respond("result",{report});
  expect(!q("results").hidden && document.querySelector(".expert-stats").textContent.includes("12345"),"No database details");
  click("advanced-mode");
  expect(!q("results").hidden && getComputedStyle(document.querySelector(".expert-stats")).display!=="none","Advanced report unavailable");
  click("simple-mode");
  expect(!q("results").hidden && getComputedStyle(document.querySelector(".expert-stats")).display==="none","Simple report too technical");
  document.querySelector('[data-destination="overview"]').click();
  respond("history",{items:[report]});
  expect(title()==="Get threat updates","Missing databases reported ready");
  respond("definitionHealth",{value:{...definitions,failure:{message:"network unavailable"}}});
  expect(title()==="An update didn’t finish","Failed update hidden");
  const refresh=q("refresh-protection"), updateStatus=q("refresh-status");
  const visibleWithinWorkspace=control=>{
    const bounds=control.getBoundingClientRect(), view=q("workspace-content").getBoundingClientRect();
    return bounds.height>0 && bounds.top>=view.top && bounds.bottom<=view.bottom &&
      bounds.left>=view.left && bounds.right<=view.right;
  };
  take();
  click("overview-action");
  expect(q("definition-health").open && document.activeElement===refresh && visibleWithinWorkspace(refresh) &&
    visibleWithinWorkspace(updateStatus),"Home sent focus to an offscreen refresh button");
  expect(visibleWithinWorkspace(q("refresh-advice")) && q("refresh-advice").textContent.includes("internet connection"),
    "Missing connection advice beside the update action");
  const longMessage="Network unavailable. ".repeat(65);
  respond("definitionHealth",{value:{...definitions,failure:{message:longMessage}}});
  expect(visibleWithinWorkspace(refresh) && visibleWithinWorkspace(updateStatus) &&
    q("health-detail").textContent.includes(longMessage),"Long update details displaced the action or disappeared");
  const retryAfter=new Date(Date.now()+3600000).toISOString();
  respond("definitionHealth",{value:{...definitions,failure:{message:"Service busy",retry_after:retryAfter}}});
  expect(visibleWithinWorkspace(q("refresh-advice")) && q("refresh-advice").textContent.includes("Retry after"),
    "A service cooldown must show when to retry");
  click("advanced-mode");
  click("inspect-definitions");
  expect(document.activeElement===refresh && visibleWithinWorkspace(refresh),"Advanced refresh shortcut lost focus");
  respond("careProgress",{op:"definitionRefresh",message:"Checking"});
  respond("monitorPage",{page:"definitions"});
  expect(refresh.disabled && document.activeElement===updateStatus && visibleWithinWorkspace(updateStatus),
    "Menu bar shortcut did not focus progress during an update");
  respond("careData",{op:"definitionRefresh",value:{status:"current"}});
  respond("monitorPage",{page:"definitions"});
  expect(!refresh.disabled && document.activeElement===refresh && visibleWithinWorkspace(refresh),
    "Menu bar shortcut did not return to the refresh action");
  expect(take().every(r=>["interfaceMode","definitionHealth","scheduleStatus"].includes(r.action)),
    "Navigating to update details triggered work");
  click("simple-mode");
  document.querySelector('[data-destination="overview"]').click();
  respond("definitionHealth",{value:{success:{checked:"2020-01-01T00:00:00Z"},missing:[]}});
  expect(title()==="Check for updates","Old databases reported verified");
  respond("definitionHealth",{value:definitions});
  expect(title()==="Checks are on","Verified settings did not recover");
  expect(q("refresh-advice").hidden && !q("refresh-advice").textContent,"Outdated retry advice after recovery");
  respond("careData",{op:"indicatorRefresh",value:delayed});
  expect(title()==="AI updates delayed" && q("overview-note").textContent.includes("Wait to install") &&
    q("overview-note").textContent.includes("automatically") && q("summary-updates").textContent.includes("AI"),
    "AI delay confused with antivirus failure");
  click("overview-action");
  expect(!q("feed-alert").hidden && q("refresh-status").textContent.includes("AI") &&
    q("health-status").textContent.includes("Last verified") && visibleWithinWorkspace(refresh),
    "Missing source and retry detail");
  click("advanced-mode");
  click("simple-mode");
  expect(title()==="AI updates delayed","Mode switch lost a feed delay");
  respond("downloadStatus",{enabled:true,state:"denied"});
  expect(title()==="Allow Downloads access","AI delay hid a permission problem");
  respond("downloadStatus",{enabled:true,state:"ready",unchecked:1});
  expect(title()==="Check missed downloads","AI delay hid missed downloads");
  respond("downloadStatus",{enabled:true,state:"ready"});
  respond("history",{items:[{...report,detections:1}]});
  expect(title()==="Review flagged files","AI delay hid a detection");
  respond("history",{items:[report]});
  respond("definitionHealth",{value:{success:{checked:"2020-01-01T00:00:00Z"},missing:[]}});
  expect(title()==="Check for updates","AI delay hid outdated virus definitions");
  respond("definitionHealth",{value:{...definitions,failure:{message:"network unavailable"}}});
  expect(title()==="An update didn’t finish" && !q("refresh-status").textContent.includes("AI"),
    "Mixed failures appeared to affect AI alone");
  respond("definitionHealth",{value:definitions});
  respond("careError",{op:"ruleRefresh"});
  respond("careData",{op:"indicatorRefresh",value:current});
  expect(title()==="AI updates delayed","Rule failure lost when reports recovered");
  respond("careData",{op:"ruleRefresh",value:current});
  expect(title()==="Checks are on" && q("feed-alert").hidden && !q("refresh-status").textContent.includes("AI"),
    "AI warning persisted after both sources recovered");
  respond("history",{items:[report,{...report,id:"older",detections:1,older:true}]});
  expect(title()==="Review flagged files","Last clean result hid an outstanding detection");
  respond("history",{items:[report]});
  respond("appUpdateStatus",{...app,status:"failed",daily:true});
  expect(title()==="Check for a new version","App update failure hidden");
  respond("appUpdateStatus",{...app,daily:true});
  respond("downloadStatus",{enabled:true,state:"ready",unchecked:2});
  expect(title()==="Check missed downloads","Exhausted retries hidden");
  respond("history",{items:[{...report,skipped:1}]});
  expect(title()==="Review missed downloads","Repeated incomplete scan offered no explanation");
  respond("history",{items:[report]});
  respond("downloadStatus",{enabled:true,state:"ready"});
  expect(title()==="Checks are on","Resolved download warning remained visible");
  respond("alertStatus",{requested:false,enabled:false});
  respond("schedule",{enabled:false,approval:true});
  respond("careProtection",{op:"aiAudit",enabled:false});
  click("overview-secondary");
  expect(q("guided-setup").open,"Cannot complete partial setup");
  q("setup-alerts").checked=false;
  q("setup-scan").checked=false;
  take();
  click("setup-enable");
  const remaining=take();
  expect(remaining.length===1 && remaining[0].review==="aiAudit" && remaining[0].enabled,
    "Partial setup reset active settings, duplicated an approval or ignored an opt-out");
  respond("careProtection",{op:"aiAudit",enabled:true});
  click("pick-now");
  expect(take().some(r=>r.action==="choose"),"Picker not connected");
  respond("selection",{items:["/sample/Test.txt"]});
  click("advanced-mode");
  click("simple-mode");
  expect(!q("home").hidden && q("scope").dataset.selected==="custom" &&
    q("selected-paths").textContent.includes("Test.txt"),"Selection lost across mode change");
  const skill={id:"record",name:".skill-lock.json",group:"Skill installs",flagged:true,installNames:["example-notes"],
    reasons:["reported-skill-reference","reported-skill-source"]};
  const warning={...review,flagged:1,rows:[skill]};
  document.querySelector('[data-destination="overview"]').click();
  const incoming={...warning,rows:[{name:"New notes.md",group:"Downloads",id:"opaque",flagged:true,reasons:["install-script"]}]};
  respond("careProgress",{op:"aiDownloads",message:"Checking new downloads…"});
  respond("careData",{op:"aiDownloads",value:incoming});
  expect(title()==="Check a new download","An automatic download warning was hidden");
  click("overview-action");
  const arrived=q("aiDownloads-result");
  expect(document.activeElement===arrived && arrived.textContent.includes("New notes.md") &&
    !arrived.querySelector(".remedy"),"Automatic result lacks a safe review route");
  take();
  arrived.querySelector(".risk-entry button").click();
  expect(take().some(r=>r.op==="revealReview" && r.review==="aiDownloads" && r.id==="opaque"),
    "Automatic review was not bound to a native reference");
  respond("careProgress",{op:"aiDownloads",message:"Checking another file…"});
  expect(q("clear-incoming").disabled,"A pending check offered a clear action that could not run");
  respond("careData",{op:"aiDownloads",value:incoming});
  click("clear-incoming");
  expect(take().some(r=>r.op==="clearIncoming"),"Missing session-only clear action");
  respond("careIdle",{op:"aiDownloads",cleared:true});
  expect(!arrived.textContent && !securityChecks.aiDownloads.value,"Cleared review was retained");
  const assistants=(claude,codex)=>respond("careData",{op:"integrations",value:{
    claude:"previous",codex:"installed",connections:{claude,codex}}});
  const off={state:"off"}, configured={state:"configured"};
  assistants(off,off);
  document.querySelector('[data-destination="overview"]').click();
  take();
  click("open-assistant-checks");
  expect(document.activeElement===q("assistant-checks") && q("assistant-codex").disabled &&
    take().every(r=>r.op!=="connectAssistant"),"Opening setup changed settings or allowed stale actions");
  assistants(off,off);
  expect(q("assistant-hosts").textContent.includes("Instructions only") &&
    q("incoming-status").textContent.includes("after they arrive"),"Instructions and automatic monitoring were confused");
  respond("downloadStatus",{enabled:false,state:"off"});
  expect(q("incoming-status").textContent.includes("Turn on Downloads"),"Disabled monitoring looked active");
  respond("downloadStatus",{enabled:true,state:"ready"});
  q("assistant-codex").focus();
  click("assistant-codex");
  const connect=take().find(r=>r.op==="connectAssistant");
  expect(connect?.host==="codex" && connect.enabled && !!connect.requestID &&
    q("assistant-claude").disabled,"Assistant setup skipped native approval or allowed duplicate actions");
  respond("careIdle",{requestID:connect.requestID});
  expect(q("assistant-codex").textContent==="Set up…" && document.activeElement===q("assistant-codex"),
    "Cancelled setup looked active or lost focus");
  click("assistant-codex");
  respond("careIdle",{requestID:take().find(r=>r.op==="connectAssistant").requestID,connection:configured});
  expect(q("assistant-hosts").textContent.includes("Restart Codex") && !q("assistant-hosts").textContent.includes("Test received ·"),
    "Configured settings claimed a verified connection");
  click("assistant-test");
  click("assistant-refresh");
  expect(take().some(r=>r.op==="integrations"),"Refresh skipped the assistant status");
  assistants({state:"disabled"},{...configured,result:"test",date:checked});
  expect(q("assistant-hosts").textContent.includes("Test received ·") && q("assistant-claude").disabled &&
    q("assistant-test").parentElement.open,"Missing receipt or disabled hooks override");
  click("assistant-codex");
  const remove=take().find(r=>r.op==="connectAssistant");
  expect(remove?.host==="codex" && remove.enabled===false,"Disconnect action changed the wrong host");
  respond("careIdle",{requestID:remove.requestID,connection:off});
  expect(!q("assistant-test") && !q("assistant-hosts").textContent.includes("Test received"),"Opt-out retained a receipt");
  assistants({state:"paused"},{state:"unavailable"});
  expect(!q("assistant-claude").disabled && q("assistant-claude").textContent==="Turn off…" &&
    q("assistant-codex").disabled,"Paused settings cannot be removed, or unsafe settings can be overwritten");
  assistants(off,off);
  document.querySelector('[data-destination="overview"]').click();
  respond("careData",{op:"aiAudit",value:warning});
  expect(title()==="Check an AI skill","Home failed to surface a reported skill source");
  click("overview-action");
  const priority=q("ai-priority");
  expect(!priority.hidden && priority.textContent.includes("example-notes") &&
    priority.textContent.includes("Don’t use this skill"),"Source risk was hidden behind a link mention");
  priority.querySelector("button").click();
  const record=q("aiAudit-result").querySelector(".risk-entry[open]");
  expect(record?.textContent.includes("Keep the record") && !record.querySelector(".remedy"),
    "Install record warning offered the wrong file action");
  respond("careData",{op:"aiAudit",value:{...warning,rows:[{...skill,reasons:["install-script"]}]}});
  expect(priority.textContent.includes("Pause before running scripts"),"Setup script had no next step");
  respond("careData",{op:"aiAudit",value:review});
  expect(priority.hidden,"Resolved skill warning persisted");
  // A concealed instruction outranks an ordinary setup script. Only the line
  // number identifies it. Reported sources still come first.
  const concealed={id:"risk",name:"SKILL.md",skill:"calendar",group:"Claude Code",flagged:true,serious:true,
    reasons:["concealed-instructions","install-script"],lines:{"concealed-instructions":[8]}};
  respond("careData",{op:"aiAudit",value:{...review,flagged:2,rows:[concealed,{...skill,id:"script",reasons:["install-script"]}]}});
  expect(priority.textContent.includes("Don’t use this yet") && priority.textContent.includes("line 8") &&
    q("aiAudit-result").textContent.includes("1 item of high concern"),"High concern lost its priority or line number");
  priority.querySelector("button").click();
  const risk=q("aiAudit-result").querySelector(".risk-entry[open]");
  expect(risk?.dataset.reference==="risk" && risk.querySelector(".review-badge.serious") &&
    risk.querySelector(".line-reference")?.textContent==="Line 8","Review opened the wrong item or hid its line");
  document.querySelector('[data-destination="overview"]').click();
  expect(title()==="Review an AI tool" && q("overview").textContent.includes("high concern"),"Home hid a high concern AI file");
  respond("careData",{op:"aiAudit",value:{...review,flagged:2,rows:[warning.rows[0],concealed]}});
  expect(title()==="Check an AI skill","A text pattern hid a reported source");
  respond("careData",{op:"aiAudit",value:review});
  respond("careData",{op:"startupAudit",value:{...review,flagged:1,changes:0,rows:[{id:"agent",name:"com.apple.example.plist",
    group:"Your login",flagged:true,serious:true,reasons:["startup-impersonation"]}]}});
  expect(title()==="Check a startup item","Home hid a high concern startup item");
  click("overview-action");
  expect(q("startupAudit-result").textContent.includes("Apple or Google name"),"Startup warning had no explanation");
  respond("careData",{op:"startupAudit",value:review});
  document.querySelector('[data-destination="skills"]').click();
  take();
  click("skill-jump");
  const url=q("skill-link"), pkg=document.querySelector(".skill-form input[type=checkbox]");
  const edit=value=>{url.value=value;url.dispatchEvent(new Event("input"));};
  expect(document.activeElement===url && !take().some(r=>r.op==="skillCheck"),"Link shortcut checked without consent");
  edit("https://skills.sh/example/paper-kit/notes");
  expect(pkg.disabled && pkg.checked && !q("skill-notice").hidden && url.getAttribute("aria-describedby")==="skill-notice",
    "Directory check allowed partial inspection");
  function submitLink(verdict,reasons) {
    document.querySelector(".skill-form button").click();
    const request=take().filter(r=>r.op==="skillCheck");
    expect(request.length===1 && request[0].package,"Wrong link request or duplicate");
    respond("carePreflight",{op:"skillCheck",requestID:request[0].requestID,value:{verdict,reasons}});
    return q("preflight-results").firstElementChild;
  }
  const held=submitLink("review_required",["confirm-skill-publisher"]);
  expect(held.textContent.includes("Confirm the publisher") && !held.textContent.includes("No known matches"),
    "Directory listed a trusted result");
  held.querySelector("button").click();
  expect(document.activeElement===url && !take().some(r=>r.op==="skillCheck"),"Publisher action followed an unverified link");
  edit("https://skills.sh/another/paper-kit/notes");
  const blocked=submitLink("blocked",["reported-skill-source"]);
  expect(blocked.textContent.includes("Source blocked") && blocked.textContent.includes("Don’t use the skill"),
    "Missing blocked source advice");
  expect(blocked.textContent.includes("another/paper-kit") && q("preflight-results").lastElementChild.textContent.includes("example/paper-kit"),
    "Cloned names made two publishers look identical");
  blocked.querySelector("button").click();
  expect(take().filter(r=>r.op==="aiAudit").length===1 && document.activeElement===q("aiAudit-action"),
    "Reported source action did not request a local check");
  respond("careData",{op:"aiAudit",value:review});
  edit("https://example.org/notes.md");
  expect(!pkg.disabled && !pkg.checked && q("skill-notice").hidden && !url.hasAttribute("aria-describedby"),
    "Directory setting leaked to a different link");
  edit("https://github.com/example/paper-kit/tree/main/notes");
  expect(pkg.checked && !pkg.disabled,"GitHub folders lost the package default");
  respond("careData",{op:"secureDownload",value:{verdict:"review_required",reasons:["use_skill_check"]}});
  const openChecker=q("download-actions").querySelector("button");
  expect(openChecker.textContent==="Open skill checker","No path from Downloads to the checker");
  take();
  openChecker.click();
  expect(document.activeElement===q("skill-link") && !take().some(r=>r.op==="skillCheck"),
    "Switching to AI security submitted the link or lost focus");
  expect(resultAdvice({...report,detections:1,findings:[{reason:"AI skill · Matches a ZIP in JFrog’s reported catalog"}]})
    .includes("verify its source"),"Reported ZIP described as proven malware");
  // Storage: explain what can go, preselect only what tools rebuild, and send exact references.
  const space=(id,place,level,name,bytes,more={})=>({id,place,level,name,bytes,kind:"space",path:"/Users/example/"+name,clear:level!=="manage",...more});
  const map={total:1e12,free:2e11,time:checked,snapshots:3,unmeasured:["Trash"],hidden:{count:0,bytes:0},disk:{total:1e12,free:2e11,available:3e11},items:[
    space("tool","folder","manage",".tool",5e10),space("docker","docker","manage","Docker",6e10),space("npm","cache","rebuild","npm",12e9),
    space("old-task","packages","rebuild","a1",2e9,{tool:"Codex"}),space("new-task","packages","choose","b2",1e9,{tool:"Codex"}),
    space("build","appcache","choose","Builds · 2.0",4e9,{newest:true}),space("pictures","personal","manage","Pictures",9e10,{partial:true})]};
  respond("definitionHealth",{value:definitions,disk:{total:1e12,free:2e11,available:3e11}});
  document.querySelector("[data-destination=overview]").click();
  expect(q("summary-storage").textContent.includes("300 GB available"),"Home left out space macOS can free");
  click("summary-storage");
  const content=q("care-content"), primary=()=>[...content.querySelectorAll(".space-section .care-primary")].filter(b=>!b.hidden);
  expect(q("care-title").textContent==="Storage" && content.textContent.includes("300 GB available of 1 TB"),"Storage hid free space");
  expect(content.textContent.includes("This includes 100 GB that macOS is still holding"),"Held space wasn’t explained");
  take();
  content.querySelector(".disk-card button").click();
  expect(take().filter(r=>r.op==="storage").length===1 && !q("stop-review").hidden,"Storage check could not start or stop");
  respond("careData",{op:"storage",value:map});
  expect(content.textContent.includes("Easy to clear · 14 GB") && content.textContent.includes("At least 90 GB") &&
    content.textContent.includes("Other large folders · 50 GB") && content.textContent.includes("doesn’t let this app measure the Trash") &&
    content.textContent.includes("Volumes can hold databases") && content.textContent.includes("Couldn’t measure: Trash"),"Storage explanation missing");
  expect(primary().length===1 && primary()[0].textContent==="Move 14 GB to Trash…","A folder that needs a decision was preselected");
  expect(content.querySelectorAll("[data-space]").length===4 && !content.querySelector("[data-space=docker]"),"A managed folder could be selected");
  content.querySelector("[data-space=old-task]").click();
  expect(content.querySelector("[aria-label='Select all: Packages in older AI tasks']").checked===false &&
    primary()[0].textContent==="Move 12 GB to Trash…","Selection total is wrong");
  primary()[0].click();
  const move=take().find(r=>r.op==="batch");
  expect(move.refs.length===1 && move.refs[0].source==="space" && move.refs[0].id==="npm","Wrong folders sent for confirmation");
  respond("careBatch",{requestID:move.requestID,value:{moved:["npm"],failed:[]}});
  expect(content.textContent.includes("12 GB is in the Trash") && content.textContent.includes("Time Machine") &&
    !content.querySelector("[data-space=npm]") && content.textContent.includes("Easy to clear · 2 GB"),"Cleared folder stayed on the list");
  expect(!lowDisk({total:1e12,free:2e11}) && lowDisk({total:1e12,free:2e10}) && lowDisk({total:25e10,free:2e10}) &&
    !lowDisk({total:25e10,free:3e10}) && !lowDisk({total:1e12,free:14e9,available:172e9}) && !lowDisk(undefined) && diskText(999.7e6)==="1 GB" && diskText(0)==="0 bytes","Low space rule or size text");
  return checks;
})()
