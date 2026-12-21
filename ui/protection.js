"use strict";
// Local reviews use only opaque file references. Values and commands stay out of WebKit.
const securityChecks = {
  startupAudit: {label:"Startup & add-ons", button:"Review this Mac", watch:true},
  aiAudit: {label:"Installed AI tools", button:"Check this Mac", watch:true},
  aiSelection: {label:"Selected files", button:"Choose files or folders…"}
};
el("aiAudit-card").querySelector("button").onclick=()=>goCare("skills");
el("startupAudit-card").querySelector("button").onclick=()=>goCare("startup");
const localReasons = {
  "ai-observed":"This file is visible for the first time. The earlier check could not cover all files.",
  "ai-added":"This file appeared after the last comparison. Check that you installed it.",
  "ai-changed":"The file contents or access mode changed. Verify the update before using this tool.",
  "startup-new":"Added since your saved comparison. Check when you installed the related app.",
  "startup-changed":"Contents or permissions changed since your saved comparison. Check for an expected update.",
  "startup-location":"The startup command uses a relative path, Downloads or a temporary folder. Confirm the location before trusting it.",
  "startup-writable":"Other users can edit this startup file. Verify its permissions.",
  "startup-script":"This item can launch a script. Verify the app and script source.",
  "startup-keepalive":"macOS can restart this service automatically. Check that you still use it.",
  "extension-all-sites":"This extension requests access across sites. Consider limiting its site access in your browser.",
  "extension-sensitive":"Requested permissions include sensitive browser features such as history, cookies or download access. Check the browser for active grants.",
  "extension-files":"This extension requests access to local files. Review file URL access in the browser.",
  "reference-only":"No selected permission or change signals. Check the publisher before trusting this item.",
  "agent-approval":"The agent can bypass an approval or sandbox. Require confirmation for sensitive actions.",
  "untrusted-directive":"The text attempts to change an assistant’s instructions. Review its source before use.",
  "mcp-command":"An MCP server can start a local process. Verify the publisher and the command before enabling it.",
  "mcp-remote":"A remote MCP server may receive tool inputs. Confirm who runs it and what it needs.",
  "mcp-insecure":"A remote server uses unencrypted HTTP. Use a trusted HTTPS endpoint instead.",
  "mcp-credentials":"This integration passes headers, environment variables or URL parameters. Limit credentials to this tool.",
  "mcp-wide-files":"A server argument covers a whole home folder or disk. Limit access to a single project.",
  "config-unreadable":"The configuration could not be fully interpreted. Inspect it manually before enabling it.",
  "config-parser-unavailable":"TOML review requires Python 3.11 or later. Use the standalone app.",
  "size-limit":"This file exceeds the 2 MiB review limit.",
  "depth-limit":"This folder exceeds the nesting limit. Choose a smaller folder.",
  "archive-incomplete":"The archive could not be reviewed completely. Keep it closed.",
  linked:"Symbolic links are excluded. Check the original file directly.",
  unavailable:"This item is missing, offline or unsupported. Check its location.",
  access:"Access was denied. Review the folder permissions before retrying.",
  changed:"This item changed during review. Check it again."
};
function reviewHeadline(value) {
  if (value.connectionChanges) return value.connectionChanges+(value.connectionChanges===1 ? " connection to review" : " connections to review");
  if (value.changes && value.partialReference) return "New observations to review";
  if (value.changes && value.connectionCount!=null) return value.changes+(value.changes===1 ? " AI file changed" : " AI files changed");
  if (value.referenceInvalid) return "Comparison unavailable";
  if (value.removed && !value.flagged) return value.removed+" removed since comparison";
  if (value.flagged) return value.flagged + (value.flagged===1 ? " file needs review" : " files need review");
  if (value.limited || value.skipped) return "Check incomplete";
  return value.checked ? "No risk rules matched" : "No matching files found";
}
function reviewWarning(state) {
  const value=state.value;
  return Boolean(state.issue || value?.flagged || value?.skipped || value?.limited || value?.removed || value?.referenceInvalid);
}
function localActivity(entries) {
  const alerts=[];
  if (checkingOneFile) entries.push(["Checking file",()=>{
    showScreen("home");
    el("before-open").focus();
  },el("before-open-status").textContent]);
  for (const [op,state] of Object.entries(securityChecks)) {
    const open=()=>{
      goCare(op==="startupAudit" ? "startup" : "skills");
      const target=el(op+(state.busy ? "-action" : "-result"));
      target?.focus({preventScroll:true});
      target?.scrollIntoView({block:"nearest"});
    };
    if (state.busy) entries.push([state.label,open,state.progress || "Checking…"]);
    else if (reviewWarning(state)) alerts.push([state.label,open,state.issue || reviewHeadline(state.value)]);
  }
  return alerts;
}
function runLocalCheck(op) {
  if (securityChecks[op].busy) return;
  send("care",{op});
}
function monitorButton(op) {
  const button=control(securityChecks[op].enabled ? "On" : "Off",()=>send("care",{
    op:"watchProtection",review:op,enabled:!securityChecks[op].enabled
  }));
  button.setAttribute("role","switch");
  button.setAttribute("aria-label","Watch "+securityChecks[op].label);
  button.setAttribute("aria-checked",String(!!securityChecks[op].enabled));
  return button;
}
const permissionLabels = {
  "mcp-remote":"Remote access", "mcp-command":"Local command", "mcp-wide-files":"Broad file access",
  "mcp-credentials":"Credential settings", "mcp-insecure":"Unencrypted connection",
  "automatic-hooks":"Automatic actions", "agent-approval":"Fewer approvals", "broad-agent-permissions":"Broad tool access"
};
function permissions(codes) {
  return codes.map(key=>permissionLabels[key] || "Review setting").join(" · ");
}
function explainChange(box, item) {
  if (item.gained?.length) box.append(node("p","New signals · "+permissions(item.gained),"permission-gain"));
  if (item.lost?.length) box.append(node("p","No longer detected · "+permissions(item.lost),"meta"));
}
function aiComparison(panel,value,state) {
  const box=node("div","","comparison-bar"), text=node("div","");
  const amount=value.connectionCount;
  text.append(node("strong",amount+(amount===1?" connection":" connections")+" in settings"));
  const label=value.referenceInvalid ? "Your saved comparison couldn’t be read. Review these results before replacing it." :
    value.partialReference ? "First check had gaps · "+stamp(value.reference) :
    value.reference ? (value.savedReference ? "Saved comparison" : "First check this session")+" · "+stamp(value.reference) :
    value.canSave ? "Later checks will compare with this one until you quit." : "Finish the check to compare all files.";
  text.append(node("p",label,"meta"));
  const changes=[];
  if (value.reference) {
    if (value.changes && value.partialReference) changes.push(value.changes+" changed or first seen");
    else if (value.changes) changes.push(value.changes+(value.changes===1?" file added or changed":" files added or changed"));
    if (value.removed) changes.push(value.removed+(value.removed===1?" file removed":" files removed"));
    if (value.removedConnections) changes.push(value.removedConnections+(value.removedConnections===1?" connection removed or disabled":" connections removed or disabled"));
    if (value.removed==null) changes.push("Removal check incomplete");
    text.append(node("p",changes.join(" · ") || "No changes since comparison.","meta"));
  }
  box.append(text);
  if (value.canSave && !state.issue) box.append(control(value.savedReference || value.referenceInvalid ? "Replace comparison…" : "Save comparison…",
      ()=>send("care",{op:"aiAudit",saveReference:true}),"text-button"));
  panel.append(box);
}
function changeLabel(change) {
  return change==="observed" ? "First seen" : change==="added" ? "New" : "Changed";
}
function aiHistory(card,value) {
  const items=value.activity || [];
  if (!items.length && !value.activityIssue) return;
  const details=node("details","","ai-history"), title=node("summary","Change history on this Mac");
  details.id="ai-history";
  details.dataset.reference="saved-activity";
  title.append(node("span",String(items.length),"activity-count"));
  details.append(title);
  if (value.activityIssue) details.append(node("p","History could not be saved or read. Current results are still available.","report-warning"));
  details.append(node("p","Watching keeps the last 30 distinct checks. Counts compare with the reference in use at that time. No file names, connection names or settings are stored here.","meta"));
  for (const item of items) {
    const row=node("div","","ai-event");
    const summary=[item.checked+" checked", item.connectionCount+(item.connectionCount===1 ? " connection" : " connections")];
    if (item.flagged) summary.push(item.flagged+" to review");
    if (item.limited || item.skipped) summary.push("Incomplete");
    row.append(node("strong",stamp(item.finished)),node("span",summary.join(" · ")));
    const status=[];
    if (item.connectionChanges) status.push(item.connectionChanges+(item.connectionChanges===1 ? " new or changed connection" : " new or changed connections"));
    if (item.removedConnections) status.push(item.removedConnections+(item.removedConnections===1 ? " removed or disabled connection" : " removed or disabled connections"));
    if (item.changes) status.push(item.changes+(item.changes===1 ? " file changed or first seen" : " files changed or first seen"));
    if (item.removed) status.push(item.removed+" removed");
    if (item.reference) {
      const note=status.join(" · ") || (item.skipped || item.limited ? "Partial check" : "No changes");
      row.append(node("p",note+" since "+stamp(item.reference)+(item.partialReference ? " (partial)" : ""),"meta"));
    }
    row.append(node("p",["Rules v"+item.ruleVersion,permissions(item.signals)].filter(Boolean).join(" · "),"meta"));
    details.append(row);
  }
  details.append(control("Clear history…",()=>send("care",{op:"clearAIHistory"}),"text-button"));
  card.append(details);
}
function aiConnections(entry,row,valid) {
  explainChange(entry,row);
  if (row.removedConnections) entry.append(node("p",row.removedConnections+(row.removedConnections===1 ?
      " connection removed or disabled." : " connections removed or disabled.")));
  if (!row.connections?.length) return;
  const list=node("div","","connection-list");
  let shown=0;
  const more=control("Show more connections",append,"text-button");
  function append() {
    for (const link of row.connections.slice(shown,shown+8)) {
      const item=node("div","","connection"), top=node("div","","connection-title");
      if (link.change) top.append(node("span",changeLabel(link.change),"review-badge"));
      top.append(node("strong","Connection "+link.number));
      if (valid) top.append(control("Show name…",()=>requestCare("aiName",{id:row.id,number:link.number},"Verifying connection…"),"text-button"));
      item.append(top, node("p",permissions(link.reasons) || "No specific access signals.","meta"));
      explainChange(item,link);
      list.append(item);
      shown++;
    }
    more.hidden=shown>=row.connections.length;
  }
  append();
  entry.append(list,more,node("p","Settings show possible access. To stop a connection you don’t recognize, disable it in the AI app and restart that app.","meta"));
}
function renderReviewResult(box,op,previousCount) {
  const state=securityChecks[op], value=state.value;
  if (state.issue) box.append(node("p",state.issue,"report-warning"));
  if (!value) return;
  const panel=node("section","","protection-result");
  panel.dataset.warning=String(reviewWarning(state));
  panel.append(node("strong",(state.issue ? "Previous result · " : "")+state.label+" · "+reviewHeadline(value)));
  const summary=[value.checked+" checked",value.skipped+" incomplete",stamp(value.finished)];
  if (value.ruleVersion) summary.push("Rules v"+value.ruleVersion+" ("+value.source+")");
  panel.append(node("p",summary.join(" · "),"meta"));
  if (value.rulesChecked) panel.append(node("p","Rule feed last checked "+stamp(value.rulesChecked),"meta"));
  if (op==="aiAudit" && value.connectionCount!=null) aiComparison(panel,value,state);
  if (op==="startupAudit") {
    const comparison=value.reference ? "Compared with "+stamp(value.reference)+" · "+value.changes+" new or changed" +
        (value.removed==null ? " · Removal check incomplete" : " · "+value.removed+" removed") :
      "No comparison saved. Review this list before saving it on this Mac.";
    panel.append(node("p",comparison,"meta"));
    if (value.canSave && !state.issue) panel.append(control(value.reference ? "Replace comparison…" : "Save comparison…",
      ()=>send("care",{op,saveReference:true}),"text-button"));
  }
  if (value.limited) panel.append(node("p","Review limit reached. Choose smaller folders to finish checking.","report-warning"));
  if (value.flagged) panel.append(node("p","These signals need context. A legitimate tool may need a permission listed here.","meta"));
  let shown=0;
  const more=control("Show more",()=>append(),"text-button");
  const list=node("div","");
  function append() {
    for (const row of value.rows.slice(shown,shown+20)) {
      const entry=node("details","","risk-entry");
      entry.dataset.reference=row.id || "";
      const heading=node("summary","");
      if (row.change) heading.append(node("span",changeLabel(row.change),"review-badge"));
      heading.append(node("strong",row.skill ? row.name+" · "+row.skill : row.name),node("span",row.group+(row.partial ? " · Incomplete" : ""),"meta"));
      entry.append(heading);
      if (op==="aiAudit") aiConnections(entry,row,row.id && !state.issue);
      for (const code of row.reasons) {
        if (row.connections && code==="ai-changed" && row.connections.some(l=>l.change)) continue;
        entry.append(node("p",localReasons[code] || checkReasons[code] || "Review this item manually."));
      }
      const actions=node("div","","row-actions");
      if (op==="aiAudit" && !state.issue && row.quarantineKind && row.id) {
        const label=row.quarantineKind==="skill" ? "Quarantine instructions…" : "Quarantine settings…";
        actions.append(control(label,()=>requestCare("aiQuarantine",{id:row.id},"Reviewing file…",label),"text-button remedy"));
      }
      if (row.id) actions.append(control("Show in Finder",()=>send("care",{op:"revealReview",review:op,id:row.id}),"text-button"));
      if (actions.childElementCount) entry.append(actions);
      list.append(entry);
      shown++;
    }
    more.hidden=shown>=value.rows.length;
    more.textContent="Show more · "+(value.rows.length-shown)+" remaining";
  }
  do { append(); } while (shown<previousCount && shown<value.rows.length);
  panel.append(list,more);
  if (op==="aiAudit") aiHistory(panel,value);
  box.append(panel);
}
function updateSecurity(op) {
  const state=securityChecks[op], card=el(op+"-card");
  if (card) {
    const button=card.querySelector("button");
    button.textContent=state.busy ? "Checking…" : state.issue ? "Check incomplete" :
      state.value ? reviewHeadline(state.value) : op==="startupAudit" ? "Review changes" : "Review tools and permissions";
    card.dataset.warning=String(reviewWarning(state));
  }
  const action=el(op+"-action"), result=el(op+"-result");
  if (!action || !result) return;
  action.textContent=state.busy ? "Cancel check" : state.button;
  action.onclick=()=>state.busy ? send("care",{op:"cancelReview",review:op}) : runLocalCheck(op);
  action.setAttribute("aria-busy",String(!!state.busy));
  const toggle=el(op+"-watch");
  if (toggle && state.watch) {
    const replacement=monitorButton(op);
    replacement.id=toggle.id;
    const focused=document.activeElement===toggle;
    toggle.replaceWith(replacement);
    if (focused) replacement.focus({preventScroll:true});
  }
  if (!state.busy) {
    const expanded=new Set([...result.querySelectorAll("details[open]")].map(item=>item.dataset.reference));
    const previousCount=result.querySelectorAll(".risk-entry").length;
    const openFirst=op==="aiAudit" && !!state.value?.connectionChanges &&
        ![...result.querySelectorAll(".risk-entry")].some(item=>item.dataset.reference===state.value.rows[0]?.id);
    const focused=document.activeElement?.closest(".risk-entry");
    const focusIndex=focused ? [...focused.querySelectorAll("summary,button")].indexOf(document.activeElement) : -1;
    result.replaceChildren();
    renderReviewResult(result,op,previousCount);
    for (const entry of result.querySelectorAll("details")) {
      if (expanded.has(entry.dataset.reference) || (openFirst && entry===result.querySelector(".risk-entry"))) entry.open=true;
      if (focusIndex>=0 && result.contains(entry) && focused.dataset.reference===entry.dataset.reference) {
        entry.querySelectorAll("summary,button")[focusIndex]?.focus({preventScroll:true});
      }
    }
  }
}
function protectionPanel(box, ops, title, description, monitoring) {
  const card=node("section","","review-card protection-panel");
  card.append(node("h2",title), node("p",description,"meta"));
  const actions=node("div","","row-actions");
  card.append(actions);
  for (const op of ops) {
    const action=control(securityChecks[op].button,()=>runLocalCheck(op),op===ops[0]?"care-primary":"secondary");
    action.id=op+"-action";
    actions.append(action);
  }
  const op=ops[0], row=node("div","","automatic-option"), copy=node("div","");
  const button=monitorButton(op);
  button.id=op+"-watch";
  copy.append(node("strong","Watch for changes"),node("p",monitoring));
  row.append(copy,button);
  card.append(row);
  box.append(card);
  for (const key of ops) {
    const result=node("div","");
    result.id=key+"-result";
    result.tabIndex=-1;
    result.setAttribute("aria-live","polite");
    card.append(result);
    updateSecurity(key);
  }
}
function receiveSecurity(event) {
  const state=securityChecks[event.op];
  if (event.historyCleared && state.value) {
    state.value.activity=[];
    state.value.activityIssue=false;
    el("announce").textContent="AI change history cleared.";
  }
  if (event.event==="careProtection") state.enabled=event.enabled;
  else {
    state.busy=event.event==="careProgress";
    state.progress=state.busy ? event.message : "";
    state.issue=event.event==="careError" ? event.message : "";
    if (event.event==="careData") {
      state.value=event.value;
    }
  }
  updateSecurity(event.op);
  refreshActivity();
  if (event.op==="aiSelection" && event.event==="careData" && !el("care").hidden && careTab==="skills") {
    el("aiSelection-result")?.scrollIntoView({block:"nearest"});
  }
}

let checkingOneFile=false;
el("before-open").onclick=()=>send("care",checkingOneFile ?
  {op:"cancelReview",review:"beforeOpening"} : {op:"beforeOpening"});
function receiveFileCheck(e) {
  const box=el("before-open-status");
  checkingOneFile=e.event==="careProgress";
  if (!checkingOneFile) refreshActivity();
  el("before-open").textContent=checkingOneFile ? "Cancel file check" : "Scan before opening…";
  if (e.event==="careIdle") return;
  box.hidden=false;
  box.replaceChildren();
  if (checkingOneFile || e.event==="careError") {
    box.textContent=e.message || "Checking file…";
    box.dataset.warning=String(!checkingOneFile);
    refreshActivity();
    return;
  }
  const r=e.value;
  const clear=r.state==="finished" && r.checked===1 && !r.skipped && !r.detections;
  box.dataset.warning=String(!clear);
  box.append(node("strong",r.detections ? "Detection found. Keep the file closed." :
    clear ? "No known matches. The file stayed closed." : "Check incomplete. Keep the file closed."));
  if (r.saved===false) box.append(node("p","Report could not be saved. Check again to enable actions."));
  else box.append(control("View report",()=>openReport(r),"text-button"));
  el("announce").textContent=box.textContent;
  send("history");
  send("definitionHealth");
}
