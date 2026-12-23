"use strict";
// Local reviews use only opaque file references. Values and commands stay out of WebKit.
const securityChecks = {
  startupAudit: {label:"Startup & add-ons", button:"Review this Mac", watch:true},
  aiAudit: {label:"Installed AI tools", button:"Check this Mac", watch:true},
  aiDownloads: {label:"AI checks in Downloads"},
  aiSelection: {label:"Selected files", button:"Choose files or folders…"}
};
el("aiAudit-card").querySelector("button").onclick=()=>goCare("skills");
el("startupAudit-card").querySelector("button").onclick=()=>goCare("startup");
// Keep in step with SERIOUS in ai_text.py. A test compares both lists.
const seriousReasons = new Set(["reverse-shell","password-request","concealed-instructions","hidden-text",
  "encoded-instructions","secret-transfer","suspicious-download","reported-package","reported-artifact","reported-repository",
  "reported-skill-source","reported-skill-file","reported-skill-archive","reported-skill-pattern",
  "startup-remote-code","startup-injection","startup-impersonation"]);
function seriousFirst(reasons) {
  return [...reasons].sort((a,b)=>Number(seriousReasons.has(b))-Number(seriousReasons.has(a)));
}
function reportedRow(row) {
  return row.reasons.some(code=>code.startsWith("reported-"));
}
function highConcern(value) {
  return value?.rows?.filter(row=>row.serious).length || 0;
}
// The worker reports line numbers only. The text itself never reaches this page.
function adviceNode(tag,text,lines) {
  const item=node(tag,text);
  if (lines?.length) item.append(" ",node("span",(lines.length===1 ? "Line " : "Lines ")+lines.map(n=>n.toLocaleString()).join(", "),"line-reference"));
  return item;
}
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
  "startup-remote-code":"This starts a command that downloads, decodes or conceals code each time it runs. Treat it as hostile unless you set it up yourself.",
  "startup-injection":"This loads extra code into another app through a DYLD setting. Few legitimate apps do this.",
  "startup-impersonation":"This uses an Apple or Google name but starts something else. Malware often borrows these names. Find out what installed it.",
  "startup-hidden":"The program is in a hidden folder. Check which app put it there.",
  "linked-profile":"This shell profile is a link, often from a dotfile manager. The original file wasn’t checked.",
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
  "config-unreadable":"We couldn’t read these AI settings. Leave the tool off until you can verify them in the app that added it.",
  "config-parser-unavailable":"TOML review requires Python 3.11 or later. Use the standalone app.",
  "size-limit":"This file exceeds the 2 MiB review limit.",
  "depth-limit":"This folder exceeds the nesting limit. Choose a smaller folder.",
  "archive-incomplete":"The archive could not be reviewed completely. Keep it closed.",
  linked:"This link could not be verified within a supported skill folder. Check the original file directly.",
  "missing-source":"The linked file is missing. Check the installation in your AI app.",
  "linked-helper":"Only the location of this helper was checked. Scan the original file or folder before using it.",
  "image-asset":"PNG image. The instructions check does not analyze image content.",
  "empty-marker":"An empty setup marker contains no text to review.",
  "compiled-cache":"Compiled Python can run code. Use a file scan to check this cache and verify the original script.",
  "site-metadata":"This site generator cache is stored in a binary format. Use a file scan to check it.",
  unavailable:"This item is missing, offline or unsupported. Check its location.",
  access:"Access was denied. Review the folder permissions before retrying.",
  changed:"This item changed during review. Check it again."
};
function reviewGaps(value) {
  return Math.max(0,(value.skipped || 0) - (value.supporting || 0));
}
function focusReview(row, gaps=false) {
  const result=el("aiAudit-result");
  const filter=result.querySelector(gaps ? '[data-filter="gaps"]' : '[data-filter="all"]');
  if (filter?.getAttribute("aria-pressed")==="false") filter.click();
  // The worker sorts reported matches and changes to the first page. Match by
  // opaque identity so a previously selected filter cannot open a different item.
  const item=row && [...result.querySelectorAll(".risk-entry")].find(entry=>entry.dataset.reference===row.id);
  if (item) item.open=true;
  const target=item?.querySelector("summary") || result;
  target.focus({preventScroll:true});
  target.scrollIntoView({block:"start"});
}
function reviewHeadline(value) {
  const serious=highConcern(value), signal=reviewSignal(value);
  if (signal && reportedRow(signal))
    return value.rows.some(row=>skillSignal(row.reasons)) ? "Check skills before use" : "Reported threats to review";
  if (serious) return serious===1 ? "1 item of high concern" : serious+" items of high concern";
  if (signal) return "Check skills before use";
  if (value.connectionChanges) return value.connectionChanges+(value.connectionChanges===1 ? " connection to review" : " connections to review");
  if (value.changes && value.partialReference) return "New observations to review";
  if (value.changes && value.connectionCount!=null) return value.changes+(value.changes===1 ? " AI file changed" : " AI files changed");
  if (value.referenceInvalid) return "Comparison unavailable";
  if (value.removed && !value.flagged) return value.removed+" removed since comparison";
  if (value.flagged) return value.flagged + (value.flagged===1 ? " file needs review" : " files need review");
  if (value.limited || reviewGaps(value) || (value.indicators && value.indicators.status!=="current")) return "Check incomplete";
  if (value.supporting) return value.checked ? "No risks flagged in checked text" : "Only supporting items found";
  return value.checked ? "No risk rules matched" : "No matching files found";
}
function reviewWarning(state) {
  const value=state.value;
  return Boolean(state.issue || value?.flagged || (value && reviewGaps(value)) || value?.limited || value?.removed || value?.referenceInvalid ||
    (value?.indicators && value.indicators.status!=="current"));
}
function localActivity(entries) {
  const alerts=[];
  if (downloadCheck.running) {
    entries.push([downloadCheck.ready ? "Ready to save" : "Checking a download",openCheckedDownload,el("download-result").innerText]);
  } else if (downloadCheck.unread) alerts.push(["Download result",openCheckedDownload,el("download-result").textContent]);
  if (checkingOneFile) entries.push(["Checking file",()=>{
    showScreen("home");
    el("before-open").focus();
  },el("before-open-status").textContent]);
  for (const [op,state] of Object.entries(securityChecks)) {
    const open=()=>{
      goCare(op==="startupAudit" ? "startup" : "skills");
      const target=el(op+(state.busy && state.button ? "-action" : "-result"));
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
  securityChecks[op].requested=send("care",{op});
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
  "reported-skill-source":"Reported skill source", "reported-skill-record":"Recorded download",
  "reported-skill-archive":"Reported archive", "reported-skill-related":"Repository under review",
  "reported-skill-file":"Reported skill file", "reported-skill-trace":"Replacement file",
  "reported-skill-pattern":"Suspicious skill instructions", "reported-skill-reference":"Reported link",
  "install-script":"Setup script", "packed-script":"Hidden code", "reported-repository":"Reported repository",
  "reported-repository-reference":"Reported repository link",
  "reported-package":"Reported package", "reported-package-name":"Reported package name", "reported-artifact":"Reported file",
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
    value.partialReference ? "Compared with the files reviewed at "+stamp(value.reference) :
    value.reference ? (value.savedReference ? "Saved comparison" : "First check this session")+" · "+stamp(value.reference) :
    value.canSave ? "Later checks will compare with this one until you quit." : "Comparison covers only the files reviewed.";
  text.append(node("p",label,"meta"));
  const changes=[];
  if (value.reference) {
    if (value.changes && value.partialReference) changes.push(value.changes+" changed or first seen");
    else if (value.changes) changes.push(value.changes+(value.changes===1?" file added or changed":" files added or changed"));
    if (value.removed) changes.push(value.removed+(value.removed===1?" file removed":" files removed"));
    if (value.removedConnections) changes.push(value.removedConnections+(value.removedConnections===1?" connection removed or disabled":" connections removed or disabled"));
    if (value.removed==null) changes.push("Some files were excluded, so removals can’t be confirmed.");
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
    if (item.limited || reviewGaps(item)) summary.push("Incomplete");
    if (item.supporting) summary.push(item.supporting+" outside text review");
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
  // A connection may account for a file-level permission change. Keep the
  // exact signal by the connection and only list unrelated changes here.
  const links=row.connections || [];
  const other=field=>row[field]?.filter(code=>!links.some(link=>link[field]?.includes(code)));
  explainChange(entry,{gained:other("gained"),lost:other("lost")});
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
      if (valid) top.append(control("Show connection name…",()=>requestCare("aiName",{id:row.id,number:link.number},"Verifying connection…"),"text-button"));
      item.append(top, node("p",permissions(link.reasons) || "Actual access unknown. Check this tool’s settings.","meta"));
      explainChange(item,link);
      list.append(item);
      shown++;
    }
    more.hidden=shown>=row.connections.length;
  }
  append();
  entry.append(list,more,node("p","These settings describe possible access. Publisher and actual access are unknown. Disable unfamiliar connections in the AI app and restart it.","meta"));
}
function reviewAdvice(row,code) {
  if (code==="reported-skill-source" && (row.installNames || row.group==="Skill installs"))
    return "An install record points to a source reported in the skills.sh attack. If the skill is still installed, stop tasks using it and remove it from your AI app.";
  if (code==="config-unreadable" && !["MCP","Selection"].includes(row.group))
    return "We couldn’t read these settings. Leave the tool off until you’ve checked its settings in "+row.group+".";
  return localReasons[code] || checkReasons[code] || "Review this item manually.";
}
function renderReviewResult(box,op,previousCount) {
  const state=securityChecks[op], value=state.value;
  const incoming=op==="aiDownloads";
  const followup=op==="aiAudit" && el("ai-followup");
  const refocus=followup && followup.contains(document.activeElement);
  if (followup) followup.replaceChildren();
  if (state.issue) box.append(node("p",state.issue,"report-warning"));
  if (!value || (incoming && !value.checked && !reviewWarning(state))) return;
  const panel=node("section","","protection-result");
  panel.dataset.warning=String(reviewWarning(state));
  const headline=incoming && !reviewWarning(state) ? "No instruction warnings" : reviewHeadline(value);
  panel.append(node("strong",(state.issue ? "Previous result · " : "")+state.label+" · "+headline));
  const gaps=reviewGaps(value);
  const summary=[value.checked+(incoming ? " checked this session" : " checked")];
  if (gaps || !value.supporting) summary.push(gaps+" incomplete");
  if (value.supporting) summary.push(value.supporting+" outside text review");
  if (value.finished) summary.push(stamp(value.finished));
  panel.append(node("p",summary.join(" · "),"meta"));
  if (incoming && reviewWarning(state))
    panel.append(node("p","Keep these files closed. Check the publisher and the full skill before you use it. Nothing was installed or removed.","meta"));
  const gap = value.rows.find(r=>r.partial && !r.supporting);
  if (op==="aiAudit" && gaps && gap && !state.issue) {
    const remaining=gaps+(gaps===1 ? " item still needs a check" : " items still need a check");
    const why=control(remaining+" · See why",()=>focusReview(gap,true),"text-button coverage-gaps");
    if (followup && value.unchangedReview && !value.flagged && !value.limited) {
      if (gaps===1) followup.append(node("bdi",gap.name));
      followup.append(why);
      if (refocus) why.focus({preventScroll:true});
    } else panel.append(why);
  }
  if (value.indicators && value.indicators.status!=="current")
    panel.append(node("p",advisorySummary(value.indicators),"report-warning"));
  if (value.ruleVersion || value.rulesChecked || value.indicators?.status==="current") {
    const sources=node("details","","review-sources");
    sources.dataset.reference=op+"-sources";
    sources.append(node("summary","Protection sources"));
    if (value.ruleVersion) sources.append(node("p","Rules v"+value.ruleVersion+" ("+value.source+")","meta"));
    if (value.rulesChecked) sources.append(node("p","Rule feed last checked "+stamp(value.rulesChecked),"meta"));
    if (value.indicators?.status==="current") sources.append(node("p",advisorySummary(value.indicators),"meta"));
    panel.append(sources);
  }
  if (op==="aiAudit" && value.connectionCount!=null) {
    if (value.sharedDocuments || value.supporting) {
      const note=node("div","","ai-coverage");
      if (value.sharedDocuments) {
        const unit=value.sharedSkills===value.sharedDocuments ? "shared skill" : "linked document";
        note.append(node("strong",value.sharedDocuments+" "+unit+(value.sharedDocuments===1 ? "" : "s")+" checked"));
        if (value.sharedSkills && value.sharedSkills!==value.sharedDocuments)
          note.append(node("span","Includes "+value.sharedSkills+(value.sharedSkills===1 ? " shared skill" : " shared skills")));
      }
      if (value.supporting) note.append(node("p","Supporting items are outside this check. Use a file scan for images, compiled code or the original helper folders."));
      panel.append(note);
    }
    aiComparison(panel,value,state);
    aiHistory(panel,value);
  }
  if (op==="startupAudit") {
    const comparison=value.reference ? "Compared with "+stamp(value.reference)+" · "+value.changes+" new or changed" +
        (value.removed==null ? " · Removal check incomplete" : " · "+value.removed+" removed") :
      "No comparison saved. Review this list before saving it on this Mac.";
    panel.append(node("p",comparison,"meta"));
    if (value.canSave && !state.issue) panel.append(control(value.reference ? "Replace comparison…" : "Save comparison…",
      ()=>send("care",{op,saveReference:true}),"text-button"));
  }
  if (value.limited) panel.append(node("p",incoming ?
    "Some checks or reports were incomplete. Choose the affected downloads to check them again. This list holds up to 64 warnings." :
    "Review limit reached. Choose smaller folders to finish checking.","report-warning"));
  if (highConcern(value)) panel.append(node("p",(op==="startupAudit" ? "Find out what installed the items marked High concern. " :
    "Don’t use the items marked High concern until you’ve reviewed them. ")+"A match shows what the text or setting does. It can’t prove intent.","report-warning"));
  else if (!incoming && value.flagged && (op!=="aiAudit" || !value.changes) && !reviewSignal(value))
    panel.append(node("p","A legitimate tool may need these permissions. Check its source before enabling it.","meta"));
  let shown=0, rows=value.rows;
  const more=control("Show more",()=>append(),"text-button");
  const list=node("div","");
  if (op==="aiAudit" && (gaps || value.supporting || value.sharedDocuments)) {
    const filters=node("div","","ai-filters");
    filters.setAttribute("role","group");
    filters.setAttribute("aria-label","Filter installed AI review");
    const choices=[
      ["all","All details",value.rows],
      ["flags","To review",value.rows.filter(row=>row.flagged)],
      ["gaps","Incomplete",value.rows.filter(row=>row.partial && !row.supporting)],
      ["shared","Linked",value.rows.filter(row=>row.shared)],
      ["support","Supporting",value.rows.filter(row=>row.supporting)]
    ].filter(([, ,items])=>items.length);
    if (!choices.some(([key])=>key===state.filter)) state.filter="all";
    for (const [key,label,items] of choices) {
      if (state.filter===key) rows=items;
      const button=control(label+" ("+items.length+")",()=>{
        state.filter=key;
        for (const control of filters.children) control.setAttribute("aria-pressed",String(control===button));
        rows=items;
        list.replaceChildren();
        shown=0;
        append();
      },"text-button");
      button.dataset.filter=key;
      button.setAttribute("aria-pressed",String(state.filter===key));
      filters.append(button);
    }
    panel.append(filters);
  }
  function append() {
    for (const row of rows.slice(shown,shown+20)) {
      const entry=node("details","","risk-entry");
      entry.dataset.reference=row.id || "";
      const heading=node("summary","");
      if (row.serious) heading.append(node("span","High concern","review-badge serious"));
      if (row.change) heading.append(node("span",changeLabel(row.change),"review-badge"));
      else if (row.supporting && row.flagged) heading.append(node("span","Review file","review-badge"));
      const status=row.supporting ? "Outside text review" : row.partial ? "Incomplete" : row.shared ? "Linked" : "";
      const name=row.skill && row.name!==row.skill ? row.name+" · "+row.skill : row.name;
      heading.append(node("strong",name),node("span",[row.group,status].filter(Boolean).join(" · "),"meta"));
      entry.append(heading);
      if (row.installNames?.length) {
        const names=node("p","Listed in this install record · ");
        names.append(node("bdi",row.installNames.join(", ")+(row.moreInstalls?" and more":"")));
        entry.append(names,node("p","Keep the record. It can remain after removal and doesn’t show whether a skill ran.","meta"));
      }
      appendPackages(entry,row);
      if (op==="aiAudit") {
        aiConnections(entry,row,row.id && !state.issue);
        if (row.shared) entry.append(node("p","Mac Scanner read the original Markdown file. Review its helpers and manage shared files in the original tool.","meta"));
        else if (row.skill) entry.append(node("p","Publisher unknown. Review the skill folder in Finder, including its helper files.","meta"));
      }
      for (const code of seriousFirst(row.reasons)) {
        if (row.connections && code==="ai-changed" && row.connections.some(l=>l.change)) continue;
        entry.append(adviceNode("p",reviewAdvice(row,code),row.lines?.[code]));
      }
      const actions=node("div","","row-actions");
      if (op==="aiAudit" && !state.issue && row.quarantineKind && row.id) {
        const label=row.quarantineKind==="skill" ? "Quarantine instructions…" : "Quarantine settings…";
        actions.append(control(label,()=>requestCare("aiQuarantine",{id:row.id},"Reviewing file…",label),"text-button remedy"));
      }
      if (row.id) actions.append(control("Show in Finder",()=>send("care",{op:"revealReview",review:op,id:row.id}),"text-button"));
      if (op==="aiAudit" && row.partial && !row.supporting && !state.issue)
        actions.append(control("Recheck installed tools",()=>runLocalCheck(op),"secondary"));
      if (actions.childElementCount) entry.append(actions);
      list.append(entry);
      shown++;
    }
    more.hidden=shown>=rows.length;
    more.textContent="Show more · "+(rows.length-shown)+" remaining";
  }
  do { append(); } while (shown<previousCount && shown<rows.length);
  panel.append(list,more);
  if (incoming) {
    const clear=control("Clear this list",()=>send("care",{op:"clearIncoming"}),"text-button");
    clear.id="clear-incoming";
    panel.append(clear);
  }
  box.append(panel);
}
function reviewSignal(value) {
  return value?.rows?.find(reportedRow) || value?.rows?.find(r=>r.serious) ||
    value?.rows?.find(r=>skillSignal(r.reasons));
}
function reviewPriority(state) {
  const box=el("ai-priority"), value=state.value;
  if (!box || state.busy) return;
  const focus=box.contains(document.activeElement) ? [...box.querySelectorAll("button")].indexOf(document.activeElement) : -1;
  box.hidden=true;
  box.replaceChildren();
  if (!value || state.issue) return;
  const signal=reviewSignal(value);
  const serious=signal?.serious && !reportedRow(signal) ? signal : null, reported=serious ? null : signal;
  const row=signal || value.rows[0], link=!signal && row?.connections?.find(c=>c.change);
  const gap=value.rows.find(r=>r.partial && !r.supporting);
  const many=value.connectionChanges>1;
  let title,advice,incomplete=false;
  if (reported) {
    title="Review before using";
    const code=skillSignal(row.reasons) || row.reasons.find(s=>s.startsWith("reported-"));
    if (code==="reported-skill-source" || code==="reported-skill-file") title="Don’t use this skill";
    else if (code==="reported-skill-record") title="Check this skill’s source";
    else if (code==="reported-skill-reference") title="Avoid this link";
    else if (code==="install-script" || code==="packed-script") title="Pause before running scripts";
    const match=row.packageMatches?.find(p=>code==="reported-package" ? p.version : !p.version);
    advice=reviewAdvice(row,code);
    if (match && code==="reported-package")
      advice="This file mentions "+packageLabel(match)+", a version reported as harmful by threat.cafe. Don’t install this version.";
    else if (match && code==="reported-package-name")
      advice="A threat.cafe report names "+packageLabel(match)+" without a specific version. Check the publisher and release before use.";
  } else if (serious) {
    title=highConcern(value)===1 ? "Don’t use this yet" : highConcern(value)+" items of high concern";
    const code=seriousFirst(row.reasons)[0], lines=row.lines?.[code];
    advice=checkReasons[code]+(lines?.length ? " See line "+lines[0].toLocaleString()+"." : "");
  } else if (link) {
    title=many ? value.connectionChanges+" connections to review" : link.change==="added" ?
      "One new connection" : link.change==="observed" ? "First look at a connection" : "Connection settings changed";
    const risks=link.gained?.length ? link.gained : link.reasons;
    advice=many ? "Review the changes in each settings file before using these tools." :
      risks.includes("mcp-wide-files") ? "This tool asks for broad file access. Limit it to the folder it needs." :
      risks.includes("mcp-insecure") ? "This connection uses unencrypted HTTP. Check its source before use." :
      risks.includes("mcp-credentials") ? "Check which credentials this connection can use before enabling it." :
      risks.includes("mcp-command") ? "This connection can run a command on your Mac. If you didn’t add it, leave it off and verify who supplied it." :
      risks.includes("mcp-remote") ? "This service could receive data from your AI app. Check who runs it before use." :
      "Actual access is unknown. Check the source and permissions before use.";
  } else if (row?.change) {
    title=row.skill ? (row.change==="added" ? "New skill" : row.change==="observed" ? "Skill first seen" : "Skill instructions changed") :
      row.removedConnections ? "Connection removed or disabled" : "AI file to review";
    const risk=row.reasons.find(key=>!key.startsWith("ai-") && checkReasons[key]);
    advice=risk ? checkReasons[risk] : "Make sure you expected this change before using the tool.";
  } else if (value.limited || (reviewGaps(value) && !value.unchangedReview)) {
    const count=reviewGaps(value);
    incomplete=!!count;
    title=value.limited ? "Review limit reached" : count+(count===1 ? " item needs another check" : " items need another check");
    const reason=gap?.reasons.find(s=>localReasons[s]) || gap?.reasons.find(s=>checkReasons[s]);
    advice=value.limited ? "Choose smaller folders to check the remaining files." :
      count===1 && reason ? reviewAdvice(gap,reason) :
      "Check the reason for each item before using it. The other results are available below.";
  } else if (value.removed || value.removedConnections) {
    title="AI items removed";
    advice="Check your AI app to confirm you expected the removal. A renamed file can look like a removal.";
  } else return;
  const code=node("div","","ai-identity");
  const icon=document.querySelector('[data-destination="skills"] svg')?.cloneNode(true);
  if (icon) code.append(icon);
  const subject=reported || serious || (row?.change && !many ? row : null) ||
    (incomplete && !value.limited && reviewGaps(value)===1 ? gap : null);
  const label=subject ? [...new Set([subject.group,subject.skill,subject.installNames?.[0] || subject.name].filter(Boolean))].join("  ·  ") : "Installed AI tools";
  code.append(node("bdi",label));
  const summary=node("div","","ai-explanation");
  summary.append(code,node("h2",title),node("p",advice));
  box.append(summary);
  const actions=node("div","","ai-next");
  if (link && !many && row.id) {
    actions.append(control("Show connection name…",()=>requestCare("aiName",{id:row.id,number:link.number},"Verifying connection…"),"care-primary"));
  }
  const ref=incomplete ? gap : reported || serious || (row?.change ? row : null);
  const review=control("Review details",()=>focusReview(ref,incomplete),actions.childElementCount ? "text-button" : "care-primary");
  actions.append(review);
  box.append(actions);
  box.hidden=false;
  if (focus>=0) box.querySelectorAll("button")[focus]?.focus({preventScroll:true});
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
  if (!result) return;
  if (action) {
    action.textContent=state.busy ? "Cancel check" : state.button;
    action.onclick=()=>state.busy ? send("care",{op:"cancelReview",review:op}) : runLocalCheck(op);
    action.setAttribute("aria-busy",String(!!state.busy));
  }
  if (op==="aiDownloads") {
    result.setAttribute("aria-busy",String(!!state.busy));
    const clear=el("clear-incoming");
    if (clear) clear.disabled=!!state.busy;
  }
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
    const activeFilter=result.contains(document.activeElement) ? document.activeElement.dataset.filter : null;
    const openFirst=op==="aiAudit" && (!state.filter || state.filter==="all") && !!state.value?.connectionChanges &&
        ![...result.querySelectorAll(".risk-entry")].some(item=>item.dataset.reference===state.value.rows[0]?.id);
    const focused=document.activeElement?.closest(".risk-entry");
    const focusIndex=focused ? [...focused.querySelectorAll("summary,button")].indexOf(document.activeElement) : -1;
    result.replaceChildren();
    renderReviewResult(result,op,previousCount);
    if (op==="aiAudit") reviewPriority(state);
    if (activeFilter) result.querySelector('[data-filter][aria-pressed="true"]')?.focus({preventScroll:true});
    for (const entry of result.querySelectorAll("details")) {
      if (expanded.has(entry.dataset.reference) || (openFirst && entry===result.querySelector(".risk-entry"))) entry.open=true;
      if (focusIndex>=0 && result.contains(entry) && focused.dataset.reference===entry.dataset.reference) {
        entry.querySelectorAll("summary,button")[focusIndex]?.focus({preventScroll:true});
      }
    }
  }
}
function protectionPanel(box, ops, title, description, monitoring) {
  if (ops[0]==="aiAudit") {
    const priority=node("section","","ai-priority");
    priority.id="ai-priority";
    priority.hidden=true;
    priority.setAttribute("aria-label","Priority review");
    const followup=node("div","");
    followup.id="ai-followup";
    box.append(priority,followup);
  }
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
  for (const key of (op==="aiAudit" ? ["aiDownloads",...ops] : ops)) {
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
  if (event.cleared) state.value=null;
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
      if (!event.value.unchangedReview) state.filter="all";
      state.value=event.value;
    }
  }
  const manual=state.requested && event.event==="careData" && event.op==="aiAudit";
  const current=el("aiAudit-action")?.getBoundingClientRect();
  const inView=current && current.top>0 && current.top<innerHeight;
  if (event.event!=="careProtection" && !state.busy) state.requested=false;
  updateSecurity(event.op);
  if (manual && inView && !el("care").hidden && careTab==="skills" && !el("ai-priority")?.hidden) {
    el("workspace-content").scrollTop=0;
  }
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

// The only save handle in WebKit is a single-use native ticket.
const downloadCheck={running:false,ready:false,unread:false};
const downloadMessages={
  "archive-type-mismatch":"This download looks like a ZIP with a different file type or a hidden skill. Ask the publisher for the original file.",
  public_https_required:"Use a public HTTPS link without a username or password.",
  unsupported_url:"Enter a complete public HTTPS address.",
  unsupported_download:"Use a direct file link with a supported filename. Web pages and links without a filename aren’t supported.",
  download_limit:"Choose a file no larger than 128 MiB.",
  large_ai_download:"Text files and ZIPs must be 4 MiB or smaller for instruction review.",
  unverified_length:"The server did not confirm the file size or a complete transfer.",
  truncated_response:"The download ended early. Try again.",
  download_limit_or_timeout:"The download took too long. Try again.",
  quarantine_failed:"macOS download protection couldn’t be applied. Check your disk and try again.",
  download_exists:"This name is already in Downloads. Your existing file is unchanged.",
  save_unavailable:"Couldn’t save to Downloads. Check folder access and available space.",
  fetch_or_inspection_failed:"The file couldn’t be fully downloaded or checked. Verify the public link and try again."
};
function openCheckedDownload() {
  downloadCheck.unread=false;
  if (el("home").hidden) showScreen("home");
  el("activity").open=false;
  el("open-download").setAttribute("aria-expanded","true");
  el("checked-download").hidden=false;
  (el("download-result").hidden ? el("download-url") : el("download-result")).focus({preventScroll:true});
  el("checked-download").scrollIntoView({block:"nearest"});
  refreshActivity();
}
el("open-download").onclick=()=>{
  if (el("checked-download").hidden) openCheckedDownload();
  else {
    el("checked-download").hidden=true;
    el("open-download").setAttribute("aria-expanded","false");
  }
};
el("download-form").onsubmit=event=>{
  event.preventDefault();
  const field=el("download-url"), url=field.value.trim();
  if (downloadCheck.running || !url || !send("care",{op:"secureDownload",url})) return;
  field.value="";
  receiveDownloadCheck({event:"careProgress",message:"Preparing a private check…"});
};
function receiveDownloadCheck(event) {
  const result=el("download-result"),actions=el("download-actions");
  const value=event.offer || event.value || {};
  const ready=!!event.offer, running=event.event==="careProgress";
  const verdict=value.verdict || (event.event==="careIdle" ? "discarded" : "incomplete");
  const failed=!running && ["blocked","incomplete","review_required"].includes(verdict);
  downloadCheck.running=running;
  downloadCheck.ready=ready;
  downloadCheck.unread=!running && (el("home").hidden || el("checked-download").hidden);
  el("download-explainer").hidden=el("download-form").hidden=el("download-help").hidden=true;
  result.hidden=false;
  result.dataset.working=String(running && !ready);
  result.dataset.warning=String(failed);
  actions.replaceChildren();
  result.replaceChildren();
  const titles={
    ready:"No known threats matched",saved:"Saved to Downloads",discarded:"Private copy discarded",
    expired:"Check expired · Nothing saved",review_required:"Review needed · Nothing saved",
    incomplete:"Check incomplete · Nothing saved",blocked:value.reasons?.includes("reported-skill-source") ?
      "Source blocked · Nothing saved" : "Threat detected · Nothing saved"
  };
  result.append(node("strong",running && !ready ? event.message : titles[verdict]));
  if (ready || verdict==="saved") {
    const facts=node("p","","file-facts");
    facts.append(node("bdi",value.name),node("span",sizeText(value.size)+" · From "+value.source));
    result.append(facts,
      node("p",ready ? "Save only if you trust the source. This copy expires after five minutes." :
        "The file hasn’t been opened. macOS download protection is in place."));
  }
  if (failed) {
    appendPackages(result,value);
    const reasons=node("ul","");
    for (const reason of value.reasons || []) {
      reasons.append(node("li",downloadMessages[reason] || checkReasons[reason] || "A complete check wasn’t possible. Try again."));
    }
    if (reasons.childElementCount) result.append(reasons);
    else result.append(node("p",event.message || "Please check your connection and try again."));
  }
  if (ready) {
    actions.append(control("Save to Downloads…",()=>send("care",{op:"saveDownload",ticket:event.ticket}),"care-primary"));
  }
  if (running && !event.saving) {
    actions.append(control(ready ? "Discard" : "Cancel check",()=>{
      if (send("care",{op:"discardDownload"})) {
        actions.replaceChildren();
        result.textContent="Discarding private copy…";
      }
    },ready ? "text-button" : "secondary"));
  }
  if (!running) {
    send("definitionHealth");
    if (value.reasons?.includes("use_skill_check")) {
      actions.append(control("Open skill checker",()=>{
        goCare("skills");
        focusSkillForm();
      },"care-primary"));
    }
    actions.append(control("Check another link",()=>{
      actions.hidden=result.hidden=true;
      result.replaceChildren();
      el("download-explainer").hidden=el("download-form").hidden=el("download-help").hidden=false;
      el("download-url").focus();
    },"secondary"));
  }
  actions.hidden=!actions.childElementCount;
  if (!el("home").hidden && !el("checked-download").hidden && (ready || !running)) {
    actions.scrollIntoView({block:"nearest"});
  }
  refreshActivity();
}
