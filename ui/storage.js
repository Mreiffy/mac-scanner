// What uses the disk, grouped by what someone can safely do about it.
let storageMap = null;
const storageGroups = {
  cache:["Tool downloads","Tools download or build these again. You may need to run an install command first."],
  packages:["Packages in older AI tasks","Libraries copied into each task. Your code stays. Install them again if you go back to the task."],
};
const storageChoices = {
  appcache:["App caches","Most apps rebuild these, but some keep finished work here. Check each name first."],
  installer:["Old installers in Downloads","You usually don’t need an installer after the app is installed."],
  packages:["Packages in recent AI tasks","These tasks changed in the last two weeks. Removing their packages can interrupt them."],
};
const storageAdvice = {
  tasks:item=>"Project copies made for AI tasks. They can hold work you haven’t saved to GitHub, so remove finished tasks in "+item.name+".",
  models:item=>"Downloaded AI models. Delete ones you don’t use in "+item.name+".",
  docker:()=>"In Docker Desktop, remove unused images first. Volumes can hold databases, so check them before removing any.",
  simulators:()=>"In Xcode, open Window → Devices and Simulators and delete simulators you don’t use.",
  archives:()=>"In Xcode, open Window → Organizer. Keep archives for versions people still use, because crash reports need them.",
  backups:()=>"In Finder, connect the device and choose Manage Backups. A deleted backup can’t be recovered.",
  trash:()=>"Check what’s inside, then empty the Trash in Finder.",
  wallpaper:()=>"In System Settings, open Wallpaper and choose a still picture. macOS downloads a video again if you pick it.",
  appdata:item=>"Data kept by "+item.name+". Look for a storage or downloads setting in the app.",
};
// Finder and the confirmation window count in thousands, so match them here.
function diskText(bytes) {
  const units = ["bytes","KB","MB","GB","TB"];
  let n = bytes, u = 0;
  while (n >= 999.5 && u < units.length - 1) { n /= 1000; u++; }
  return n.toLocaleString(undefined,{maximumFractionDigits:u < 3 || n >= 100 ? 0 : 1})+" "+units[u];
}
function lowDisk(disk) {
  return disk?.total > 0 && availableSpace(disk) >= 0 && availableSpace(disk) < Math.min(disk.total/10,50e9);
}
// Include space macOS frees by itself, so the figure matches Finder.
function availableSpace(disk) { return Math.max(disk.available ?? 0,disk.free); }
function folderNote(item) {
  if (item.place==="system") return "Used by macOS and your installed apps. Don’t remove files here yourself.";
  if (item.name.startsWith(".")) return "A hidden folder kept by a tool. Check that tool’s settings before removing anything.";
  if (item.name.startsWith("Library/")) return item.rest ? "Smaller items kept by your apps. Large ones are listed above." : "Kept by your apps. Don’t remove files here yourself.";
  return "A folder in your home folder. Open it to see what’s inside.";
}
const spaceRef=item=>({source:"space",id:item.id});
const movedSpace=item=>completedActions.has(refKey(spaceRef(item)));
const totalSpace=items=>items.reduce((sum,item)=>sum+item.bytes,0);
function resetStorageSelection() {
  selectedItems.clear();
  for (const item of storageMap?.items || []) if (item.level === "rebuild" && item.clear) selectedItems.add(item.id);
}
function diskSummary(box, disk) {
  const card=node("div","","review-card disk-card");
  const low=lowDisk(disk);
  card.dataset.warning=String(low);
  card.append(node("h2",disk ? diskText(availableSpace(disk))+" available of "+diskText(disk.total) : "What’s using your space?"));
  if (disk) {
    const bar=document.createElement("progress");
    bar.max=disk.total;bar.value=disk.total-availableSpace(disk);
    bar.setAttribute("aria-label","Disk space used");
    card.append(bar);
  }
  const waiting=disk ? availableSpace(disk)-disk.free : 0;
  if (waiting>1e9) card.append(node("p","This includes "+diskText(waiting)+" that macOS is still holding, mostly for recent backups. It frees this when you need it, so space you cleared today may not show as empty yet.","meta"));
  card.append(node("p",storageMap ? "Checked "+stamp(storageMap.time)+". Nothing moves until you confirm it." :
    (low ? "Your Mac is low on space, so updates and apps may stop working properly. " : "")+
    "Find the largest folders, including hidden ones, and see what you can safely clear.","meta"));
  card.append(operationButton(storageMap ? "Check again" : "Find what’s using space","storage",
    ()=>requestCare("storage",{},"Looking for large folders. macOS may ask you to allow access…"),storageMap ? "secondary" : "care-primary"));
  box.append(card);
}
function spaceRow(item, note, selectable, changed) {
  const row=node("div","","detail space-row"), head=node(selectable ? "label" : "div","","space-head");
  const name=node("strong",item.name);
  name.dir="auto";
  if (selectable) {
    const check=document.createElement("input");
    check.type="checkbox";
    check.checked=selectedItems.has(item.id);
    check.dataset.space=item.id;
    check.onchange=()=>{ selectedItems[check.checked ? "add" : "delete"](item.id); changed(); };
    head.append(check);
  }
  head.append(name,node("strong",(item.partial ? "At least " : "")+diskText(item.bytes)));
  row.append(head);
  if (note) row.append(node("p",note,"meta"));
  const actions=node("div","","row-actions");
  actions.append(control("Show in Finder",()=>requestCare("locate",{ref:spaceRef(item)},"Locating item…"),"text-button"));
  if (item.path) row.append(node("div",item.path,"detail-path"));
  row.append(actions);
  return row;
}
function spaceSection(box, title, intro, items, build) {
  if (!items.length) return;
  const section=node("section","","review-card space-section"), heading=node("h2",title+" · "+diskText(totalSpace(items)));
  heading.tabIndex=-1;
  section.append(heading,node("p",intro,"meta"));
  build(section);
  box.append(section);
}
function reviewButton(items) {
  const chosen=()=>items.filter(item=>selectedItems.has(item.id));
  const button=operationButton("","file",()=>{
    const refs=chosen().slice(0,120).map(spaceRef);
    if (refs.length) requestCare("batch",{refs},"Checking the selected items…");
  },"care-primary");
  const update=()=>{
    const selected=chosen();
    button.hidden=!selected.length;
    button.textContent="Move "+diskText(totalSpace(selected))+" to Trash…";
  };
  update();
  return {button,update};
}
function spaceGroup(section, title, note, items, update) {
  const group=node("details","","care-group"), heading=node("div","","space-group");
  group.open=expandedGroups.has(title);
  group.ontoggle=()=>{ if (group.isConnected) expandedGroups[group.open ? "add" : "delete"](title); };
  group.append(node("summary",title+" · "+items.length+" · "+diskText(totalSpace(items))));
  const all=document.createElement("input");
  all.type="checkbox";
  all.setAttribute("aria-label","Select all: "+title);
  const sync=()=>{
    const count=items.filter(item=>selectedItems.has(item.id)).length;
    all.checked=count===items.length;
    all.indeterminate=count>0 && count<items.length;
    update();
  };
  all.onchange=()=>{
    for (const item of items) selectedItems[all.checked ? "add" : "delete"](item.id);
    for (const check of group.querySelectorAll("[data-space]")) check.checked=selectedItems.has(check.dataset.space);
    sync();
  };
  for (const item of items) group.append(spaceRow(item,item.tool ? item.tool+" task" : item.newest ? "Newest in this folder" : "",true,sync));
  heading.append(all,group);
  section.append(heading,node("p",note,"meta space-note"));
  sync();
}
function clearableSection(box, title, intro, items, groups) {
  spaceSection(box,title,intro,items,section=>{
    const {button,update}=reviewButton(items);
    for (const [place,[name,note]] of Object.entries(groups)) {
      const rows=items.filter(item=>item.place===place);
      if (rows.length) spaceGroup(section,name,note,rows,update);
    }
    section.append(button);
  });
}
function renderStorage(box) {
  const items=(storageMap?.items || []).filter(item=>!movedSpace(item));
  const disk=overview.disk || storageMap;
  diskSummary(box,disk);
  if (!storageMap) return;
  const moved=storageMap.items.filter(movedSpace);
  if (moved.length) {
    const done=node("section","","review-card space-done");
    done.append(node("h2",diskText(totalSpace(moved))+" is in the Trash"),
      node("p","Check that your apps still work, then empty the Trash in Finder to get the space back."+
        (storageMap.snapshots ? " Time Machine keeps recent snapshots on this Mac, so some of it may take about a day to return." : ""),"meta"),
      control("Open Trash",()=>requestCare("open",{destination:"trash"},"Opening the Trash…"),"care-primary"));
    box.append(done);
  }
  const easy=items.filter(item=>item.level==="rebuild" && item.clear);
  const choose=items.filter(item=>item.level==="choose" && item.clear);
  const managed=items.filter(item=>storageAdvice[item.place]);
  const folders=items.filter(item=>["folder","system"].includes(item.place));
  const own=items.filter(item=>["personal","applications"].includes(item.place));
  const known=totalSpace(items)+totalSpace(moved), other=Math.max(0,disk.total-availableSpace(disk)-known);
  const card=box.querySelector(".disk-card"), check=card.querySelector("button");
  const parts=[["Easy to clear",easy],["Check before clearing",choose],["Clear in another app",managed],["Your files and apps",own],["Other large folders",folders]]
    .filter(([,rows])=>rows.length).map(([name,rows])=>[name,totalSpace(rows)]);
  if (other>1e9) parts.push(["macOS and everything else",other]);
  for (const [name,bytes] of parts) {
    const row=node("div","","usage-row disk-row"), meter=document.createElement("meter");
    meter.max=Math.max(...parts.map(([,n])=>n));meter.value=bytes;
    meter.setAttribute("aria-label",name);
    row.append(bytes===other ? node("span",name) : control(name,()=>{
      const target=[...box.querySelectorAll(".space-section h2")].find(h=>h.textContent.startsWith(name));
      target.focus({preventScroll:true});target.scrollIntoView({block:"start"});
    },"text-button"),meter,node("strong",diskText(bytes)));
    card.insertBefore(row,check);
  }
  clearableSection(box,"Easy to clear","These aren’t your documents or photos. Clear the ones you don’t need right now.",easy,storageGroups);
  clearableSection(box,"Check before clearing","Nothing here is selected. Pick only what you recognize and no longer need.",choose,storageChoices);
  spaceSection(box,"Clear in another app","These need the app that made them, so nothing is left broken.",managed,section=>{
    for (const item of managed) section.append(spaceRow(item,storageAdvice[item.place](item),false));
  });
  spaceSection(box,"Your files and apps","Only you can decide on these. Review large files and duplicates below.",own,section=>{
    for (const item of own) {
      const row=node("div","","compact-row"), size=node("strong",(item.partial ? "At least " : "")+diskText(item.bytes));
      row.append(item.place==="applications" ? control("Applications",()=>goCare("apps"),"text-button") : node("span",item.name),size);
      section.append(row);
    }
  });
  spaceSection(box,"Other large folders","These explain more of the disk. Most belong to tools and apps.",folders,section=>{
    for (const item of folders) section.append(spaceRow(item,folderNote(item),false));
  });
  const trashHidden=storageMap.unmeasured?.includes("Trash");
  const backupsHidden=storageMap.unmeasured?.includes("iPhone and iPad backups");
  if (trashHidden && other>20e9) {
    const note=node("div","","space-notice");
    note.append(node("p","macOS doesn’t let this app measure the Trash"+(backupsHidden ? " or iPhone and iPad backups" : "")+
        ". That could be a large part of the "+diskText(other)+" that isn’t explained here, so check the Trash first."),
      control("Open Trash",()=>requestCare("open",{destination:"trash"},"Opening the Trash…"),"secondary"));
    card.insertBefore(note,check);
  }
  const notes=[];
  if (other>1e9) notes.push("macOS and everything else includes system files, smaller folders and anything that couldn’t be measured.");
  if (storageMap.hidden?.count) notes.push(storageMap.hidden.count+" smaller items ("+diskText(storageMap.hidden.bytes)+") will show after you clear some of these and check again.");
  for (const note of notes) box.append(node("p",note,"meta"));
  if (storageMap.unmeasured?.length) {
    box.append(node("p","Couldn’t measure: "+storageMap.unmeasured.join(", ")+". Allow access, then check again.","meta"));
    links(box,[["Open Privacy settings","privacy"]]);
  }
}
