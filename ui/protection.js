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
  if (value.removed && !value.flagged) return value.removed+" removed since comparison";
  if (value.flagged) return value.flagged + (value.flagged===1 ? " file needs review" : " files need review");
  if (value.limited || value.skipped) return "Check incomplete";
  return value.checked ? "No risk rules matched" : "No matching files found";
}
function reviewWarning(state) {
  const value=state.value;
  return Boolean(state.issue || value?.flagged || value?.skipped || value?.limited || value?.removed);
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
      heading.append(node("strong",row.name),node("span",row.group+(row.partial ? " · Incomplete" : ""),"meta"));
      entry.append(heading);
      for (const code of row.reasons) entry.append(node("p",localReasons[code] || checkReasons[code] || "Review this item manually."));
      if (row.id) entry.append(control("Show in Finder",()=>send("care",{op:"revealReview",review:op,id:row.id}),"text-button"));
      list.append(entry);
      shown++;
    }
    more.hidden=shown>=value.rows.length;
    more.textContent="Show more · "+(value.rows.length-shown)+" remaining";
  }
  do { append(); } while (shown<previousCount && shown<value.rows.length);
  panel.append(list,more);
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
    const previousCount=result.querySelectorAll("details").length;
    result.replaceChildren();
    renderReviewResult(result,op,previousCount);
    for (const entry of result.querySelectorAll("details")) {
      if (expanded.has(entry.dataset.reference)) entry.open=true;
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
