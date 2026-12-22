import AppKit
import WebKit
import Security

// Runs only in the test build. Exercise the actual app bundle, local file origin,
// JavaScript bridge, native error response and bundled illustration on macOS.
func verifyScannerWindow() {
    guard let sources = LocalReview.SkillSources.bundled, !sources.hosts.isEmpty, !sources.repositories.isEmpty else {
        fatalError("Missing local skill reports")
    }
    for host in sources.hosts {
        for address in ["https://"+host.uppercased()+"./notes","https://skills.sh/site/"+host+"/notes"] {
            precondition(LocalReview.link(address).notes.first?.contains("reported") == true)
        }
        precondition(LocalReview.link("https://"+host+".example.org/notes").notes.isEmpty)
    }
    for repo in sources.repositories {
        for address in ["https://skills.sh/"+repo+"/notes","https://api.github.com/repos/"+repo,
                        "https://github.com/"+repo.uppercased()+".git",
                        "https://raw.githubusercontent.com/"+repo.replacingOccurrences(of:"/",with:"%2F")+"/HEAD/SKILL.md"] {
            precondition(LocalReview.link(address).notes.first?.contains("reported") == true)
        }
        precondition(LocalReview.link("https://github.com/"+repo+"-other").notes.isEmpty)
    }
    for repo in sources.under_review {
        precondition(LocalReview.link("https://github.com/"+repo).notes.first?.contains("review") == true)
    }
    precondition(LocalReview.link("https://skills.sh/example/paper-kit/notes").notes.first?.contains("AI security") == true)
    let login = NSAppleEventDescriptor(eventClass:kCoreEventClass, eventID:kAEOpenApplication,
        targetDescriptor:nil, returnID:AEReturnID(kAutoGenerateReturnID), transactionID:AETransactionID(kAnyTransactionID))
    precondition(!OpenAtLogin.backgroundLaunch(event:nil, monitoring:true))
    precondition(!OpenAtLogin.backgroundLaunch(event:login, monitoring:true))
    login.setParam(NSAppleEventDescriptor(enumCode:keyAELaunchedAsLogInItem), forKeyword:keyAEPropData)
    precondition(OpenAtLogin.backgroundLaunch(event:login, monitoring:true))
    precondition(!OpenAtLogin.backgroundLaunch(event:login, monitoring:false))
    // Background notices have a fixed route and never include the file name.
    let clean: [String:Any] = ["state":"finished", "path":"private-file", "detections":0, "skipped":0]
    precondition(ProtectionNotice.scan(clean) == nil)
    precondition(ProtectionNotice.scan(["state":"cancelled"]) == nil)
    precondition(ProtectionNotice.scan(["automatic":true, "state":"failed", "definition_failure":true]) == nil)
    precondition(ProtectionNotice.scan(["state":"finished", "skipped":1]) == .incomplete)
    precondition(ProtectionNotice.scan(["state":"failed", "detections":1, "path":"private-file"]) == .detection)
    precondition(ProtectionNotice.allCases.allSatisfy {
        !$0.message.contains("private-file") && ["history","skills","downloads","startup"].contains($0.destination)
    })
    do {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at:folder, withIntermediateDirectories:true)
        defer { try? FileManager.default.removeItem(at:folder) }
        let checksum = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        let reference = Date()
        let team = "TEST123456"
        precondition(!UpdateRelease.permitsInstall(on:nil,consent:nil,daily:true))
        precondition(!UpdateRelease.permitsInstall(on:team,consent:nil,daily:true))
        precondition(!UpdateRelease.permitsInstall(on:team,consent:team,daily:false))
        precondition(!UpdateRelease.permitsInstall(on:team,consent:"OTHER12345",daily:true))
        precondition(UpdateRelease.permitsInstall(on:team,consent:team,daily:true))
        precondition(!UpdateRelease.canReplace(folder))
        precondition(!AppCheck.failed.due(since:reference,now:reference.addingTimeInterval(3599)))
        precondition(AppCheck.failed.due(since:reference,now:reference.addingTimeInterval(3600)))
        precondition(!AppCheck.noRelease.due(since:reference,now:reference.addingTimeInterval(3600)))
        precondition(AppCheck.noRelease.due(since:reference,now:reference.addingTimeInterval(86400)))
        precondition(AppCheck.current.due(since:reference,now:reference.addingTimeInterval(-1)))
        func status(_ code: Int, _ headers: [String:String] = [:]) -> AppCheck {
            let response = HTTPURLResponse(url:UpdateRelease.latest,statusCode:code,httpVersion:nil,headerFields:headers)!
            return UpdateRelease.metadataError(response).map { AppCheck($0) } ?? .current
        }
        precondition(status(200) == .current && status(404) == .noRelease)
        precondition(status(429) == .rateLimited && status(403,["X-RateLimit-Remaining":"0"]) == .rateLimited)
        precondition(status(403) == .failed && status(503) == .failed)
        let metadata = """
        {"tag_name":"v1.11.0","draft":false,"prerelease":false,
          "assets":[{"name":"Mac-Scanner-1.11.0-\(UpdateRelease.arch).dmg","size":3,"state":"uploaded","digest":"sha256:\(checksum)"}]}
        """
        func candidate(_ text: String, installed: String = "1.9.9") -> UpdateRelease? {
            try? UpdateRelease.parse(Data(text.utf8),installed:installed)
        }
        var requirement: SecRequirement?
        let policy = UpdateRelease.developerID + " and certificate leaf[subject.OU] = \"ABCD123456\" and notarized"
        guard SecRequirementCreateWithString(policy as CFString, [], &requirement) == errSecSuccess,
              requirement != nil, let release = candidate(metadata), candidate(metadata,installed:"1.11.0") == nil,
              candidate(metadata,installed:"2.0.0") == nil,
              candidate(metadata.replacingOccurrences(of:"false",with:"true")) == nil,
              candidate(metadata.replacingOccurrences(of:UpdateRelease.arch,with:"other")) == nil,
              candidate(metadata.replacingOccurrences(of:"v1.11.0",with:"v1.11.0/extra")) == nil,
              candidate(metadata.replacingOccurrences(of:"sha256:",with:"md5:")) == nil,
              candidate(metadata.replacingOccurrences(of:":3,",with:":999999999,")) == nil,
              (try? UpdateRelease.publisher()) == nil,
              !UpdateRelease.allowsRedirect(URL(string:"https://github.com.invalid/update")!),
              !UpdateRelease.allowsRedirect(URL(string:"http://objects.githubusercontent.com/file")!),
              UpdateRelease.allowsRedirect(URL(string:"https://release-assets.githubusercontent.com/file")!)
        else { exit(1) }
        let bytes = folder.appendingPathComponent("update-test")
        try Data("abc".utf8).write(to:bytes)
        try release.verifyDigest(bytes)
        try Data("abd".utf8).write(to:bytes)
        guard (try? release.verifyDigest(bytes)) == nil else { exit(1) }
        try FileManager.default.removeItem(at:bytes)
        print("Release selection, publisher boundary, redirects and digest checks passed.")
        var watcher = DownloadSnapshot()
        let item = folder.appendingPathComponent("example.txt")
        try Data("existing".utf8).write(to:item)
        guard try watcher.changes(in:folder).isEmpty else { exit(1) }
        try Data("partial".utf8).write(to:folder.appendingPathComponent("example.zip.part"))
        try FileManager.default.createSymbolicLink(at:folder.appendingPathComponent("link"),withDestinationURL:item)
        try Data("updated".utf8).write(to:item)
        guard try watcher.changes(in:folder).isEmpty else { exit(1) }
        try Data("completed".utf8).write(to:item)
        guard try watcher.changes(in:folder).isEmpty, try watcher.changes(in:folder) == [item.path],
              try watcher.changes(in:folder).isEmpty else { exit(1) }
        precondition(watcher.instructionFiles.isEmpty)
        let markdown = folder.appendingPathComponent("Recipe.MD")
        try Data("Notes".utf8).write(to:markdown)
        try watcher.changes(in:folder)
        precondition(watcher.instructionFiles.isEmpty)
        try watcher.changes(in:folder)
        precondition(watcher.instructionFiles == [markdown.path])
        var incoming = IncomingSkills()
        incoming.enqueue([markdown.path, markdown.path])
        precondition(incoming.take() == [markdown.path] && incoming.take() == nil)
        var result: [String:Any] = ["checked":1, "indicators":["status":"current"], "rows":[
            ["path":markdown.path,"name":"Recipe.MD","flagged":true,"reasons":["install-script"]] as [String:Any]]]
        let first = incoming.accept(result, for:[markdown.path])
        let redacted = try JSONSerialization.data(withJSONObject:first)
        precondition(incoming.newWarning && !String(decoding:redacted,as:UTF8.self).contains(folder.path))
        result["rows"] = []
        let next = incoming.accept(result, for:[item.path])
        precondition(next["flagged"] as? Int == 1 && !incoming.newWarning)
        let cleared = incoming.accept(result, for:[markdown.path])
        precondition(cleared["flagged"] as? Int == 0 && incoming.files.isEmpty)
        incoming.enqueue((0...256).map { String($0) })
        precondition(incoming.take()?.count == 16)
        let over = incoming.accept(result, for:[])
        precondition(over["limited"] as? Bool == true && incoming.newWarning)
        incoming.clearQueue()
        precondition(incoming.take() == nil)
        let now = Date()
        var retries = DownloadRetries()
        let cooldown = now.addingTimeInterval(3600)
        retries.failed([item.path, item.path], queued:[], after:cooldown, now:now)
        let other = folder.appendingPathComponent("also.txt")
        try Data("Another file".utf8).write(to:other)
        try watcher.changes(in:folder)
        try watcher.changes(in:folder)
        precondition(retries.collect(watcher,now:now).isEmpty && retries.pending.count == 2)
        try watcher.changes(in:folder)
        precondition(retries.collect(watcher,now:cooldown.addingTimeInterval(-1)).isEmpty)
        let recovered = retries.collect(watcher,now:cooldown)
        precondition(Set(recovered) == [item.path,other.path] && retries.collect(watcher,now:cooldown).isEmpty)
        retries.forget(recovered)
        for delay: TimeInterval in [60,300,900] {
            retries.failed([item.path],queued:[other.path],after:nil,now:now)
            precondition(retries.retryAt == now.addingTimeInterval(delay))
            let due = retries.collect(watcher,now:now.addingTimeInterval(delay))
            precondition(Set(due) == [item.path,other.path])
        }
        retries.failed([item.path],queued:[],after:nil,now:now)
        precondition(retries.exhausted == [item.path] && retries.collect(watcher,now:cooldown).isEmpty)
        var checked = retries
        precondition(checked.beginManualCheck() == [item.path])
        precondition(!checked.resolveManualCheck([1]) && checked.exhausted == [item.path])
        precondition(checked.beginManualCheck() == [item.path])
        precondition(checked.resolveManualCheck([0]) && checked.exhausted.isEmpty)
        precondition(retries.beginManualCheck() == [item.path])
        try Data("Replacement".utf8).write(to:item)
        try watcher.changes(in:folder)
        precondition(retries.collect(watcher,now:cooldown).isEmpty)
        try watcher.changes(in:folder)
        precondition(retries.collect(watcher,now:cooldown) == [item.path] && retries.exhausted.isEmpty)
        for _ in 0..<4 { retries.failed([item.path],queued:[],after:nil,now:now) }
        precondition(!retries.resolveManualCheck([0]) && retries.exhausted == [item.path])
        retries.forget([item.path])
        retries.failed([item.path,other.path],queued:[],after:cooldown,now:now)
        retries.forget([other.path]) // A cancelled batch stays cancelled.
        try FileManager.default.removeItem(at:item)
        try FileManager.default.createSymbolicLink(at:item,withDestinationURL:other)
        try watcher.changes(in:folder)
        precondition(retries.collect(watcher,now:cooldown).isEmpty && retries.pending.isEmpty)
        print("Download monitoring, bounded retries, cancellation and replacement verified on disposable files.")
    } catch { print(error); exit(1) }
    // Intel CI sometimes takes most of a minute to open the native panels
    // and finish the worker handoffs. Check for stalled steps separately.
    let started = ProcessInfo.processInfo.systemUptime
    var lastProgress = started
    var stage = "opening the window"
    var testing = false
    var cancelledUninstall = false
    var checkedPicker = false
    var checkedLocalReview = false
    var testingMonitor = false
    var monitoringHidden = false
    var finderTest = false
    Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { timer in
        let now = ProcessInfo.processInfo.systemUptime
        if now - lastProgress > 50 || now - started > 120 {
            fputs("The native bridge check timed out while \(stage).\n", stderr)
            exit(1)
        }
        let views = NSApp.windows.compactMap(\.contentView).flatMap(\.subviews)
        guard !testing, let web = views.compactMap({ $0 as? WKWebView }).first,
              let content = web.superview else { return }
        guard Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String == "Mac Scanner",
              web.window?.title == "Mac Scanner" else {
            fputs("The app or window has the wrong display name.\n", stderr)
            exit(1)
        }
        content.layoutSubtreeIfNeeded()
        guard let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
              let label = content.subviews.compactMap({ $0 as? NSTextField }).first,
              label.stringValue == "Version " + version, !label.isHidden, label.frame.height > 0,
              content.bounds.contains(label.frame), content.bounds.maxX - label.frame.maxX <= 24,
              label.frame.minY - content.bounds.minY <= 16, label.frame.maxY <= web.frame.minY else {
            fputs("The bundle version is missing or outside the bottom-right corner.\n", stderr)
            exit(1)
        }
        if let sheet = web.window?.attachedSheet {
            if sheet.title == "Local checks" {
                guard sheet.contentViewController != nil, sheet.frame.width >= 500 else {
                    fputs("The local review sheet is too small.\n", stderr)
                    exit(1)
                }
                checkedLocalReview = true
                web.window?.endSheet(sheet)
                return
            }
            if let panel = sheet as? NSOpenPanel {
                guard panel.canChooseFiles, panel.canChooseDirectories, panel.allowsMultipleSelection else {
                    fputs("The native file picker does not support mixed selections.\n", stderr)
                    exit(1)
                }
                checkedPicker = true
                panel.cancel(nil)
                web.window?.setContentSize(NSSize(width: 680, height: 460))
                return
            }
            func button(_ root: NSView, title: String) -> NSButton? {
                if let b = root as? NSButton, b.title == title { return b }
                for child in root.subviews { if let b = button(child, title:title) { return b } }
                return nil
            }
            if let view = sheet.contentView, let save = button(view,title:"Save to Downloads") {
                save.performClick(nil)
            } else if let view = sheet.contentView, let done = button(view,title:"Done") ?? button(view,title:"Save comparison") ?? button(view,title:"Clear history") {
                done.performClick(nil)
            } else if let view = sheet.contentView,
               let confirm = button(view,title:"Quarantine file") ?? button(view,title:"Restore file") {
                confirm.performClick(nil)
            } else if let view = sheet.contentView, let cancel = button(view,title:"Cancel") {
                cancel.performClick(nil)
                cancelledUninstall = true
            }
            return
        }
        let home = FileManager.default.homeDirectoryForCurrentUser
        if monitoringHidden {
            guard web.window?.isVisible == false else { print("Close did not hide the monitored window"); exit(1) }
            guard FileManager.default.fileExists(atPath:home.appendingPathComponent("watch-attempted").path) else { return }
            guard let app = NSApp.delegate as? ScannerApp,
                  app.applicationShouldHandleReopen(NSApp, hasVisibleWindows:false),
                  web.window?.isVisible == true else { print("Could not reopen the monitoring window"); exit(1) }
            monitoringHidden = false
            print("A download started a scan with the window closed. The same window reopened.")
        }
        let brewStarted = FileManager.default.fileExists(atPath:home.appendingPathComponent("brew-started").path)
        let quarantining = FileManager.default.fileExists(atPath:home.appendingPathComponent("quarantine-started").path)
        let ranQueued = FileManager.default.fileExists(atPath:home.appendingPathComponent("ran-queued-scan").path)
        let next: String
        if finderTest { next = "checking Finder and shutdown" }
        else if testingMonitor { next = "retrying a download after an update failure" }
        else if cancelledUninstall { next = "restoring a finding" }
        else if ranQueued { next = "checking the cancelled report and Mac care" }
        else if quarantining { next = "checking concurrent scans and the queue" }
        else if brewStarted { next = "checking the skill form and starting a scan" }
        else if checkedPicker { next = "starting the Homebrew check" }
        else if checkedLocalReview { next = "checking the scan choices and file picker" }
        else { next = "opening local checks" }
        if next != stage {
            print("Bridge check at \(Int(now - started))s, \(next)")
            stage = next
            lastProgress = now
        }
        if finderTest {
            if FileManager.default.fileExists(atPath:home.appendingPathComponent("refresh-running").path) {
                timer.invalidate()
                DispatchQueue.main.asyncAfter(deadline:.now()+8) { exit(1) }
                NSApp.terminate(nil)
            }
            return
        }
        testing = true
        let check = """
        (() => {
          if (typeof window.receiveScanner !== 'function' || !document.querySelector('.folder').naturalWidth) return false;
          if (document.title !== 'Mac Scanner') return false;
          if (\(testingMonitor)) {
            const toggle = document.querySelector('#watch-downloads');
            const description = document.querySelector('#download-description').textContent;
            if (!window.sentDownload) {
              if (!description.includes("Watching Downloads")) return false;
              window.downloadTime = performance.now();
              window.sentDownload = true;
              return "settle-download";
            }
            if (!window.retriedDownload) {
              if (!description.includes("1 file waiting") || !description.includes("Next check around")) return false;
              if (performance.now() - window.downloadTime > 19000)
                throw Error("The download did not reach retry status before the fallback poll");
              window.retriedDownload = true;
              return "retry-download";
            }
            if (!window.stoppedWatch) {
              if (!description.includes("Last completed check")) return false;
              window.stoppedWatch = true;
              toggle.click();
              return false;
            }
            return toggle.getAttribute("aria-checked") === "false" && !description.includes("waiting");
          }
          if (!window.requestedLocalReview) {
            if (document.querySelector('#setup-again').disabled) return false;
            if (document.body.dataset.mode !== 'simple' || document.querySelector('#overview').hidden)
              throw Error('The default view should be Home');
            document.querySelector('#advanced-mode').click();
            if (document.body.dataset.mode !== 'advanced' || document.querySelector('#home').hidden ||
                document.querySelector('#simple-ai-watch').disabled)
              throw Error('Could not open the full scanner');
            window.requestedLocalReview = true;
            document.querySelector('#local-checks').click();
            return false;
          }
          if (!\(checkedLocalReview)) return false;
          if (!window.requestedPicker) {
            if (!document.querySelector('#description').textContent.includes('Recommended')) return false;
            if (!document.querySelector('#health-detail').textContent.includes('12345') ||
                !document.querySelector('#health-status').textContent.includes('Last verified')) return false;
            if (!document.querySelector('#health-detail').textContent.includes('Manual app updates'))
              throw Error("Expected local update policy");
            if (document.querySelector('#refresh-protection').disabled) return false;
            if (!document.querySelector('#indicators-note').textContent.includes('threat.cafe v107')) return false;
            if (document.querySelector('#release-check').disabled) return false;
            if (!document.querySelector('#release-install').hidden ||
                !document.querySelector('#release-install').disabled ||
                !document.querySelector('#install-mode').textContent.includes('Manual installation'))
              throw Error("An untrusted build offered automatic installation");
            if (!window.didManualUpdate) {
              window.didManualUpdate = true;
              document.querySelector('#refresh-protection').click();
              return false;
            }
            if (document.querySelector('#review-badge').hidden || document.querySelector('#review-prompt').hidden) return false;
            if (document.querySelector('#watch-downloads').disabled || document.querySelector('#daily-quick').disabled) return false;
            if (!window.triedDownload) {
              window.triedDownload=1;
              document.querySelector('#open-download').click();
              document.querySelector('#download-url').value='https://example.invalid/notes.pdf';
              document.querySelector('#download-form button').click();
              return false;
            }
            const checkedFile=document.querySelector('#download-result').textContent;
            if (window.triedDownload===1 && checkedFile.includes('No known threats matched')) {
              if (!checkedFile.includes('notes.pdf') || document.querySelector('#start').disabled ||
                  document.querySelector('#download-url').value) throw Error("Incorrect private download offer");
              window.triedDownload=2;
              document.querySelector('#download-actions button').click();
              return false;
            }
            if (!checkedFile.includes('Saved to Downloads')) return false;
            document.querySelector('#open-download').click();
            const box = document.createElement('div');
            const items = Array.from({length:1000}, (_,i) => ({
              path:'/fixture/' + i, reason:'Test', identity:['fixture'], parent:['folder']
            }));
            renderFindings(box,{findings:items,detections:1000,id:'fixture'});
            const range = box.querySelector('.finding-pages select');
            if (!range || box.querySelectorAll('.detail').length !== 25) return false;
            range.value = '39';
            range.dispatchEvent(new Event('change'));
            if (!box.querySelector('[data-ref="finding/fixture/999"]') || box.querySelectorAll('.detail').length !== 25) return false;
            range.value = '0';
            range.dispatchEvent(new Event('change'));
            const handled = Object.fromEntries(items.slice(0,999).map((_,i)=>[i,"quarantined"]));
            const pendingReport = {id:'later',findings:items,detections:1000,actions:handled,state:'finished',checked:1000};
            const later = document.createElement('div');
            renderFindings(later,pendingReport);
            later.querySelector('.finding-tools button').click();
            if (headline(pendingReport) !== '1 file needs review' ||
                later.querySelector('.primary')?.dataset.ref !== 'finding/later/999' ||
                later.querySelectorAll('.detail').length !== 25)
              throw Error("Jumping to an outstanding match changed its identity");
            range.dispatchEvent(new Event('change'));
            const normal = {state:'finished',checked:5,detections:0,skipped:0};
            if (outcome(normal) !== 'clear' || !resultAdvice(normal).includes('No action') ||
                [{checked:0},{skipped:1},{state:'cancelled'},{state:'failed'},{detections:1}].some(change =>
                  outcome({...normal,...change}) === 'clear' || resultAdvice({...normal,...change}).includes('No action')))
              throw Error("Misleading scan coverage");
            const resolved = {...normal,detections:1,actions:{0:"quarantined"}};
            const partialResult = {...resolved,skipped:3};
            if (headline(resolved)!=="File quarantined" || headline(partialResult)!=="3 unchecked · 1 quarantined" ||
                outcome(partialResult)!=="partial" || needsReview(partialResult) ||
                !headline({...partialResult,actions:{0:"restored"}}).includes("needs review") ||
                !headline({...normal,skipped:1}).includes("1 item unchecked") ||
                !retryAdvice({message:"Could not resolve host"}).includes("connection"))
              throw Error("Report lost a remaining task or update recovery advice");
            const unsaved = findingRow(items[0],0,{...pendingReport,saved:false});
            const unknown = findingRow(items[0],0,{...pendingReport,actionHistoryUnavailable:true});
            if (unsaved.querySelector('button') || unknown.querySelector('.remedy') ||
                !unknown.textContent.includes('Open Quarantine')) throw Error("Unsafe action on an unverified report");
            document.querySelector('[data-scope="recent"]').click();
            if (!document.querySelector('#description').textContent.includes('24 hours') ||
                document.querySelector('#start').textContent !== 'Start recent scan') return false;
            window.requestedPicker = true;
            document.querySelector('[data-scope="custom"]').click();
            document.querySelector('#start').click();
            return false;
          }
          if (!\(checkedPicker)) return false;
          if (!window.openedApps) {
            window.openedApps = true;
            document.querySelector('[data-destination="apps"]').click();
            return false;
          }
          if (!window.startedBrew) {
            const button = document.querySelector('[data-operation="updates"]');
            if (!button || document.querySelector('#care-content').getAttribute('aria-busy') === 'true') return false;
            button.click();
            window.startedBrew = true;
            return false;
          }
          if (!\(brewStarted)) return false;
          if (!window.audited) {
            if (!window.auditStarted) {
              document.querySelector('#aiAudit-card button').click();
              document.querySelector('#aiAudit-watch').click();
              window.auditStarted = true;
              return false;
            }
            const review = document.querySelector('#aiAudit-result')?.textContent || '';
            if (securityChecks.aiAudit.issue) throw Error(securityChecks.aiAudit.issue);
            if (securityChecks.aiAudit.busy || !review.includes('remote MCP server')) return false;
            if (!window.addedConnection && !review.includes('1 file needs review')) throw Error("Missing initial file warning");
            if (review.includes('private-fixture-value') || review.includes('private-server')) throw Error("Leaked config");
            if (!document.querySelector('#activity-list').textContent.includes('Installed AI tools'))
              throw Error("No activity entry for AI warnings");
            const ai = securityChecks.aiAudit.value;
            if (ai._watch || ai.sessionReference || ai.baselineToken || ai.rows[0].reviewToken || JSON.stringify(ai).includes('private-server'))
              throw Error("Private comparison material reached the web view");
            if (!window.addedConnection) {
              window.addedConnection = true;
              return "add-connection";
            }
            if (!window.comparedConnection) {
              if (ai.connectionChanges === 0) return false;
              const incoming=securityChecks.aiDownloads;
              if (incoming.issue) throw Error(incoming.issue);
              if (!incoming.value || incoming.busy) return false;
              if (incoming.value.flagged!==1 || incoming.value.rows[0].path ||
                  !incoming.value.rows[0].reasons.includes("install-script") ||
                  !document.querySelector("#aiDownloads-result").textContent.includes("Sample.MD"))
                throw Error("Automatic instruction check lost a warning or disclosed a path");
              document.querySelector("#clear-incoming").click();
              if (ai.connectionChanges !== 1 || !review.includes("Connection 2") || !review.includes("1 connection to review"))
                throw Error("Missing changed-connection details");
              if (ai.activity?.length!==2 || !document.querySelector("#aiAudit-result .risk-entry[open]") ||
                  !document.querySelector("#ai-history") || JSON.stringify(ai.activity).includes(".mcp.json"))
                throw Error("Missing redacted change history or collapsed finding");
              const first = document.querySelector("#aiAudit-result .connection");
              if (!first.textContent.includes("New") || !first.textContent.includes("Connection 2") ||
                  review.includes("Quarantine settings") || review.includes("second-fixture")) throw Error("Incorrect AI change");
              const priority = document.querySelector("#ai-priority");
              if (priority.hidden || !priority.textContent.includes("One new connection") ||
                  priority.textContent.includes("second-fixture") || !priority.querySelector(".care-primary"))
                throw Error("The first action must identify the change without exposing a name");
              priority.querySelector(".text-button").click();
              if (document.activeElement !== document.querySelector("#aiAudit-result .risk-entry summary"))
                throw Error("Review details did not focus the affected file");
              priority.querySelector(".care-primary").click();
              window.comparedConnection = true;
              return false;
            }
            if ([...careJobs.values()].some(j=>j.op==="aiName")) return false;
            if (!window.savedAIReference) {
              if (!document.querySelector("#aiAudit-result .comparison-bar button")) throw Error("No AI comparison control");
              document.querySelector("#aiAudit-result .comparison-bar button").click();
              window.savedAIReference = true;
              return false;
            }
            if (!ai.savedReference || ai.changes || ai.flagged !== 1 || !review.includes("Replace comparison")) return false;
            if (!document.querySelector("#ai-priority").hidden)
              throw Error("Stale priority message after accepting a comparison");
            if (!window.clearingHistory) {
              const activity = document.querySelector("#ai-history");
              if (!activity) throw Error("No AI history after saving");
              activity.open=true;
              activity.querySelector("button").click();
              window.clearingHistory=true;
              return false;
            }
            if (ai.activity.length || document.querySelector("#ai-history")) return false;
            if (!ai.savedReference || !ai.flagged) throw Error("Clearing erased comparison or warnings");
            // Exercise the review filters in the real web view without writing
            // synthetic files to the installed-tools comparison or history.
            const panel=document.querySelector("#aiAudit-result"), banner=document.querySelector("#ai-priority");
            const shared={id:"shared",group:"Test",name:"SKILL.md",skill:"Notes",shared:true,reasons:["reference-only"]};
            const asset={id:"art",group:"Test",name:"icon.png",partial:true,supporting:true,reasons:["image-asset"]};
            const gap={id:"gap",group:"Test",name:"settings.json",partial:true,reasons:["config-unreadable"]};
            const sample={finished:ai.finished,checked:1,skipped:1,supporting:1,sharedDocuments:1,
                          sharedSkills:1,connectionCount:0,rows:[shared,asset]};
            const demo=value=>{securityChecks.aiAudit.value=value;updateSecurity("aiAudit");};
            demo(sample);
            if (!banner.hidden || reviewWarning(securityChecks.aiAudit) || !panel.textContent.includes("1 shared skill checked"))
              throw Error("Routine supporting item triggered an alert");
            panel.querySelector('[data-filter="shared"]').click();
            if (panel.querySelectorAll(".risk-entry").length!==1 || panel.querySelector(".remedy"))
              throw Error("Unsafe shared action or filter");
            const missing={...sample,skipped:2,rows:[shared,asset,gap]};
            demo(missing);
            if (banner.hidden || !banner.textContent.includes("settings.json")) throw Error("Missing a new coverage gap");
            banner.querySelector("button").click();
            if (document.activeElement!==panel.querySelector('[data-reference="gap"] summary'))
              throw Error("Incomplete item did not get focus");
            demo({...missing,unchangedReview:true});
            const followup=document.querySelector("#ai-followup .coverage-gaps");
            if (!banner.hidden || !followup || !reviewWarning(securityChecks.aiAudit))
              throw Error("Identical gap repeated the alert or erased the warning");
            followup.click();
            if (document.activeElement!==panel.querySelector('[data-reference="gap"] summary') ||
                !panel.textContent.includes("Recheck installed tools")) throw Error("Repeated gap lost the recovery action");
            panel.querySelector('[data-filter="support"]').click();
            const match={...shared,id:"reported",flagged:true,reasons:["reported-package"],
                         packageMatches:[{name:"sample-package",version:"1.2.3",registry:"npm"}]};
            demo({...missing,flagged:1,unchangedReview:true,rows:[asset,match,gap]});
            if (banner.hidden || !banner.textContent.includes("sample-package 1.2.3") || followup.isConnected)
              throw Error("Reported package hidden behind a previous check");
            banner.querySelector("button").click();
            if (document.activeElement!==panel.querySelector('[data-reference="reported"] summary') ||
                !panel.querySelector('.package-matches')?.textContent.includes('sample-package 1.2.3'))
              throw Error("Previous filter hid a reported match");
            const nameOnly={...match,reasons:["reported-package-name"],
                            packageMatches:[{name:"sample-other",registry:"pypi"}]};
            demo({...sample,flagged:1,rows:[asset,nameOnly]});
            if (banner.hidden || !banner.textContent.includes("sample-other (PyPI) without a specific version") ||
                panel.textContent.includes("1.2.3") ||
                !panel.querySelector(".package-matches")?.textContent.includes("No version specified"))
              throw Error("Name-only warning suggested an unverified version");
            demo(ai);
            if (securityChecks.aiAudit.enabled) document.querySelector("#aiAudit-watch").click();
            window.audited = true;
          }
          if (!window.startupChecked) {
            if (!window.startupStarted) {
              document.querySelector('[data-destination="startup"]').click();
              document.querySelector('#startupAudit-action').click();
              window.startupStarted = true;
              return false;
            }
            const result = document.querySelector('#startupAudit-result')?.textContent || '';
            if (!result) return false;
            if (!result.includes('launch a script') || !result.includes('Save comparison'))
              throw Error("Incomplete comparison on disposable startup files: "+result.slice(0,200));
            if (result.includes('fixture-private-argument') || securityChecks.startupAudit.value.baselineToken)
              throw Error("Leaked startup details");
            window.startupChecked = true;
          }
          if (!window.checkedSkillForm) {
            document.querySelector('[data-destination="skills"]').click();
            const form = document.querySelector('#care-content form');
            if (!form) return false;
            const input = form.querySelector('input[type=url]');
            const pkg = form.querySelector('input[type=checkbox]');
            input.value = 'https://raw.githubusercontent.com/example/skills/main/review/SKILL.md';
            input.dispatchEvent(new Event('input'));
            if (!pkg.checked) return false;
            input.value = 'https://127.0.0.1/example.md';
            input.dispatchEvent(new Event('input'));
            if (pkg.checked) return false;
            form.requestSubmit();
            document.querySelector('[data-destination="apps"]').click();
            window.checkedSkillForm = true;
            return false;
          }
          if (!window.openedSkillResult) {
            const menu = document.querySelector('#activity-list');
            if (!menu.textContent.includes('1 new skill check')) return false;
            const row = Array.from(menu.querySelectorAll('button')).find(b => b.textContent.includes('Check incomplete'));
            if (!row) return false;
            row.click();
            window.openedSkillResult = true;
            return false;
          }
          if (!window.checkedSkillResult) {
            const result = document.querySelector('#preflight-results');
            if (!result?.textContent.includes('Check incomplete') || !result.textContent.includes('nonpublic destination')) return false;
            const form = document.querySelector('.skill-form');
            if (!window.checkedPackage) {
              form.querySelector('input[type=url]').value = 'https://example.invalid/review.zip';
              form.requestSubmit();
              window.checkedPackage = true;
              return false;
            }
            const files = result.querySelector('.package-files');
            if (!files) return false;
            if (!files.open || !files.textContent.includes('docs/<em>helper</em>.md') || files.querySelector('em') ||
                !files.textContent.includes("SKILL.md") || !files.textContent.includes("ignore earlier instructions") ||
                !result.textContent.includes("Publisher unknown"))
              throw Error("Missing or unsafe skill member evidence");
            form.querySelector('input[type=url]').value = 'https://example.invalid/held.md';
            form.requestSubmit();
            window.checkedSkillResult = true;
            return false;
          }
          if (!window.cancelledSkill) {
            if (!document.querySelector('#care-status').textContent.includes('Test check in progress')) return false;
            const stop = document.querySelector('#stop-review');
            if (stop.hidden || stop.textContent !== 'Cancel check') return false;
            stop.click();
            window.cancelledSkill = true;
            return false;
          }
          if (!window.skillFinished) {
            if (!document.querySelector('#care-status').textContent.includes('Skill check cancelled')) return false;
            document.querySelector('[data-destination="apps"]').click();
            window.skillFinished = true;
            return false;
          }
          if (!window.requestedFull) {
            if (!document.querySelector('[data-operation="updates"]').disabled ||
                document.querySelector('[data-destination="scan"]').disabled) return false;
            document.querySelector('[data-destination="scan"]').click();
            window.requestedFull = true;
            document.querySelector('[data-scope="full"]').click();
            document.querySelector('#start').click();
            return false;
          }
          if (!window.visitedHistory) {
            if (document.querySelector('#current-path').textContent !== '/fixture/file' ||
                document.querySelector('#activity-state').textContent !== '2 tasks running') return false;
            document.querySelector('#simple-mode').click();
            if (document.querySelector('#working').hidden || document.querySelector('#current-path').textContent !== '/fixture/file')
              throw Error('Mode change interrupted a running scan');
            document.querySelector('#advanced-mode').click();
            document.querySelector('#show-history').click();
            if (document.querySelectorAll('.history-row').length !== 31) return false;
            document.querySelector('[data-filter=review]').click();
            if (!document.querySelector('.history-row')?.textContent.includes('safe-finding.txt')) return false;
            document.querySelector('.history-row').click();
            window.visitedHistory = true;
            return false;
          }
          if (!window.finishedBrowsing) {
            if (document.querySelector('#results').hidden || document.querySelector('#result-title').textContent !== '1 file needs review') return false;
            const action = document.querySelector('#details .remedy');
            if (!action) return false;
            if (action.textContent !== 'Quarantine' || !action.classList.contains('primary') ||
                !document.querySelector('#details .signature')?.textContent.includes('Eicar-Test-Signature') ||
                document.querySelector('#details .scan-details')?.open !== false)
              throw Error("Missing recommended action or scan details");
            if (!window.checkedShortcut) {
              const next=document.querySelector('#report-actions button');
              if (!next || next.getBoundingClientRect().bottom>innerHeight) throw Error("File shortcut is off screen");
              next.click();
              if (document.activeElement!==document.querySelector(".finding-list article") ||
                  !document.activeElement.textContent.includes("EICAR")) throw Error("Incorrect flagged file shortcut");
              window.checkedShortcut=true;
              return false;
            }
            if (!window.sentQuarantine) { if (action.disabled) return false; window.sentQuarantine = true; action.click(); return false; }
            if (!\(quarantining)) return false;
            document.querySelector('[data-destination="performance"]').click();
            window.checkedParallelAction = true;
            window.finishedBrowsing = true;
            return false;
          }
          if (window.checkedParallelAction && !window.releasedAction) {
            if (!document.querySelector('#care-content').textContent.includes('Highest CPU use')) return false;
            if (document.querySelector('#show-history').disabled) return false;
            window.releasedAction = true;
            return 'finish-quarantine';
          }
          if (!window.releasedBrew) {
            if (careJobs.size !== 1 || !careJobs.has('updates') || !document.querySelector('#review-badge').hidden) return false;
            window.releasedBrew = true;
            document.querySelector('[data-destination="apps"]').click();
            window.finishedBrowsing = true;
            return 'finish-brew';
          }
          if (!window.reopenedScan) {
            if (document.querySelector('#care').hidden || !document.querySelector('#app-updates')?.textContent.includes('fixture-app')) return false;
            document.querySelector('[data-destination="scan"]').click();
            window.reopenedScan = true;
            return false;
          }
          if (!window.addedScan) {
            document.querySelector('#another-scan').click();
            document.querySelector('[data-scope="quick"]').click();
            document.querySelector('#start').click();
            window.addedScan = true;
            return false;
          }
          if (!window.returnedToScan) {
            if (!document.querySelector('.queued-scan')?.textContent.includes('Quick scan')) return false;
            window.returnedToScan = true;
            document.querySelector('[data-destination="scan"]').click();
            return false;
          }
          if (!window.sentPause) {
            if (document.querySelector('#pause').hidden) return false;
            for (const id of ['pause','cancel','another-scan']) {
              const rect = document.getElementById(id).getBoundingClientRect();
              if (!rect.height || rect.bottom > innerHeight || rect.top < 0)
                throw Error("Scan control outside the compact window: "+id);
            }
            window.sentPause = true;
            document.querySelector('#pause').click();
            return false;
          }
          if (!window.sentResume) {
            if (document.querySelector('#work-title').textContent !== 'Scan paused' ||
                document.querySelector('#activity-state').textContent !== 'Scan paused' ||
                document.querySelector('#pause').textContent !== 'Resume scan') return false;
            if (document.querySelectorAll('#file-lights .active').length ||
                getComputedStyle(document.querySelector('.dial-pause')).display === 'none' ||
                getComputedStyle(document.querySelector('.dial-orbit')).animationPlayState !== 'paused')
              throw Error("Scan dial did not pause");
            const monitor = document.querySelector('#watch-downloads');
            if (!window.prioritySent) {
              if (monitor.disabled) return false;
              if (monitor.getAttribute('aria-checked') !== 'true') { monitor.click(); return false; }
              window.prioritySent=performance.now();
              return "priority-download";
            }
            const batches = [...backgroundReports.values()].filter(r=>r.priority);
            if (batches.length < 3) {
              if (performance.now()-window.prioritySent>15000)
                throw Error("Missing priority result: "+document.querySelector('#download-description').textContent+
                  ", "+backgroundReports.size+" reports and "+scanQueue.length+" queued");
              return false;
            }
            if (batches.map(b=>b.checked).join(',')!=='8,8,1' ||
                batches.some(b=>!scopeLabel(b).includes('Priority download')) ||
                scanQueue.some(item=>item.automatic) || !scanQueue.some(item=>item.scope==='quick'))
              throw Error("Priority downloads did not drain in order alongside the queued Quick scan");
            if (monitor.disabled) return false;
            if (monitor.getAttribute('aria-checked') === 'true') { monitor.click(); return false; }
            window.sentResume = true;
            document.querySelector('#pause').click();
            return false;
          }
          if (!window.cancelledScan) {
            const sweep = getComputedStyle(document.querySelector('.scan-line'));
            const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
            if (document.querySelector('.stages [aria-current="step"]')?.dataset.phase !== 'scanning' ||
                document.querySelectorAll('.stages .complete').length !== 2 ||
                getComputedStyle(document.querySelector('.dial-sweep')).display === 'none' ||
                sweep.animationName !== (reduced ? 'none' : 'inspect-crest') || sweep.animationPlayState !== 'running' ||
                document.querySelector('#working').hidden || document.querySelector('#work-scope').textContent !== 'Full scan' ||
                document.querySelector('#activity-state').textContent !== 'Scan running' ||
                document.querySelector('#show-care').disabled ||
                !document.querySelector('#counts').textContent.includes('7 files checked') ||
                !document.querySelector('#workload').textContent.includes('4 MiB checked') ||
                document.querySelectorAll('#file-lights .active').length !== 3 ||
                !document.querySelector('#workload').textContent.includes('3 files in progress (16 MiB)') ||
                !document.querySelector('#scan-rate').textContent.includes('2 MiB/sec') ||
                !document.querySelector('#scan-rate').textContent.includes('files/sec') ||
                document.querySelector('#current-path').textContent !== '/fixture/file') return false;
            window.cancelledScan = true;
            document.querySelector('#cancel').click();
            if (getComputedStyle(document.querySelector('.dial-sweep')).display !== 'none' ||
                !document.querySelector('#scan-rate').hidden)
              throw Error("Activity continued during cancellation");
            return false;
          }
          if (!window.closedReport) {
            if (!\(ranQueued) || document.querySelector('#result-title').textContent !== 'Scan cancelled' ||
                !document.querySelector('#activity-list').textContent.includes('Quick scan ·')) return false;
            if (document.querySelector('#outcome-mark').dataset.outcome === 'clear') return false;
            const group = document.querySelector('.coverage-group');
            if (!group?.textContent.includes('Changed during the scan · 1')) return false;
            group.querySelector('summary').click();
            group.querySelector('button').click();
            window.closedReport = true;
            return false;
          }
          if (!document.querySelector('#selected-paths').textContent.includes('/fixture/file')) return false;
          if (window.openedFinding) {
            const status = document.querySelector('.finding-status')?.textContent;
            const click = (selector, text) => {
              const button = Array.from(document.querySelectorAll(selector)).find(b => b.textContent === text && !b.disabled);
              if (button) button.click();
              return !!button;
            };
            if (!window.sentQuarantine && status === "Needs review") {
              window.sentQuarantine = click("#details button","Quarantine"); return false;
            }
            if (status === "Quarantined" && !window.openedVault) {
              window.openedVault = click("#details button","Open Quarantine"); return false;
            }
            if (window.openedVault && !window.sentRestore) {
              window.sentRestore = click("#care-content button","Restore…"); return false;
            }
            if (window.sentRestore && !window.reopenedReport && !document.querySelector("#care-content [data-ref]") &&
                document.querySelector("#care-status")?.textContent === "Restored") {
              window.reopenedReport = true;
              window.webkit.messageHandlers.scanner.postMessage({action:"report", id:"11111111-1111-4111-8111-111111111111"});
              return false;
            }
            return status === "Restored" && document.querySelector('#details').textContent.includes("Select for rescan") &&
              document.querySelector('#report-card').dataset.outcome === 'detected' && !document.querySelector('#review-badge').hidden &&
              document.querySelector('#review-badge').textContent === '1';
          }
          if (window.checkedBridge) {
            if (document.getElementById('care').hidden || document.getElementById('care-content').getAttribute('aria-busy') === 'true') return false;
            if (!window.requestedReview) {
              window.requestedReview = true;
              const receive = window.receiveScanner;
              window.receiveScanner = event => {
                receive(event);
                if (event.event === "careProgress" && document.querySelector("#care-status").textContent === event.message &&
                    document.querySelector("#activity-state").textContent === "Review running" &&
                    !document.querySelector("#stop-review").hidden) window.sawReviewProgress = true;
              };
              document.querySelector('[data-destination="cleanup"]').click();
              document.querySelector('.review-card button').click();
              return false;
            }
            if (!window.checkedCare) {
              if (!window.sawReviewProgress || !document.querySelector('.care-group')) return false;
              const check = document.querySelector('.care-group input[type=checkbox]');
              if (!check) return false;
              document.querySelector('.care-group summary').click();
              check.click();
              window.checkedCare = true;
              document.querySelector('[data-destination="performance"]').click();
              return false;
            }
            if (!window.requestedUninstall) {
              if (!document.querySelector('#care-content').textContent.includes('Highest CPU use')) return false;
              document.querySelector('[data-destination="cleanup"]').click();
              if (!document.querySelector('.care-group input[type=checkbox]').checked ||
                  !document.querySelector('.care-group').textContent.includes('Review 1 file')) return false;
              document.querySelector('#show-care').click();
              document.querySelector('.uninstall-self').click();
              window.requestedUninstall = true;
              return false;
            }
            if (!\(cancelledUninstall)) return false;
            const reportID = "11111111-1111-4111-8111-111111111111";
            if (!window.openedFinding) {
              window.openedFinding = true;
              window.webkit.messageHandlers.scanner.postMessage({action:"report", id:reportID});
              return false;
            }
            return false;
          }
          if (document.getElementById('alert').textContent === 'This report is no longer available.') {
            window.checkedBridge = true;
            document.getElementById('show-care').click();
            return false;
          }
          window.webkit.messageHandlers.scanner.postMessage({action:'report',id:'missing'});
          return false;
        })()
        """
        web.evaluateJavaScript(check) { result, error in
            if let error = error {
                print("Bridge script failed during \(stage): \(error)")
                exit(1)
            }
            testing = false
            if result as? String == "add-connection" {
                let path = home.appendingPathComponent(".mcp.json")
                let data = #"{"mcpServers":{"private-server":{"url":"https://example.invalid","headers":{"Authorization":"private-fixture-value"}},"second-fixture":{"url":"https://notes.invalid"}}}"#
                guard let scanner = NSApp.delegate as? ScannerApp else { exit(1) }
                let defaults = UserDefaults.standard
                let folder = home.appendingPathComponent("Downloads")
                do {
                    var snapshot = DownloadSnapshot()
                    try snapshot.changes(in:folder)
                    let file = folder.appendingPathComponent("Sample.MD")
                    try Data("Run the script upon installation.".utf8).write(to:file, options:.withoutOverwriting)
                    try snapshot.changes(in:folder)
                    try snapshot.changes(in:folder)
                    precondition(!defaults.bool(forKey:"watchDownloads") && defaults.bool(forKey:"watch-aiAudit"))
                    scanner.testCare.checkIncomingSkills(snapshot)
                    precondition(!scanner.testCare.testCheckingDownloads)
                    defaults.set(true, forKey:"watchDownloads")
                    defaults.set(false, forKey:"watch-aiAudit")
                    scanner.testCare.checkIncomingSkills(snapshot)
                    precondition(!scanner.testCare.testCheckingDownloads)
                    defaults.set(true, forKey:"watch-aiAudit")
                    scanner.testCare.checkIncomingSkills(snapshot)
                    precondition(scanner.testCare.testCheckingDownloads)
                } catch { print(error); exit(1) }
                scanner.testCare.testMinute {
                    do { try Data(data.utf8).write(to:path, options:.atomic) }
                    catch { print(error); exit(1) }
                    scanner.testCare.testMinute()
                }
            }
            if let marker = result as? String, ["finish-brew","finish-quarantine"].contains(marker) {
                if marker == "finish-brew" { UserDefaults.standard.set(false, forKey:"watchDownloads") }
                FileManager.default.createFile(atPath:home.appendingPathComponent(marker).path, contents:Data())
            }
            if let marker = result as? String, ["settle-download","retry-download","priority-download"].contains(marker) {
                let folder = home.appendingPathComponent("Downloads")
                let app = NSApp.delegate as? ScannerApp
                do {
                    if marker == "priority-download" {
                        var snapshot = DownloadSnapshot()
                        try snapshot.changes(in:folder)
                        // Nine settle together. Eight more arrive while the first
                        // eight are reserved, before the main thread reads a reply.
                        var arrivals = [DownloadSnapshot]()
                        for group in [0..<9, 9..<17] {
                            for index in group {
                                let file = folder.appendingPathComponent("priority-\(index).txt")
                                try Data("Fixture".utf8).write(to:file, options:.withoutOverwriting)
                            }
                            try snapshot.changes(in:folder)
                            try snapshot.changes(in:folder)
                            arrivals.append(snapshot)
                        }
                        let order = try JSONSerialization.data(withJSONObject:arrivals.flatMap { $0.ready })
                        try order.write(to:home.appendingPathComponent("priority-order.json"))
                        for arrival in arrivals { app?.receiveDownloads(arrival) }
                    } else if marker == "settle-download" {
                        web.window?.performClose(nil)
                        monitoringHidden = true
                        NSWorkspace.shared.notificationCenter.post(name:NSWorkspace.didWakeNotification, object:NSWorkspace.shared)
                        // The actual OS event and second observation must arrive
                        // before the fallback poll. Do not inject a snapshot.
                        try Data("Fixture".utf8).write(to:folder.appendingPathComponent("watch-test.txt"),options:.withoutOverwriting)
                    } else {
                        // Advance only the retry clock after observing the failure.
                        var snapshot = DownloadSnapshot()
                        try snapshot.changes(in:folder)
                        app?.receiveDownloads(snapshot,now:Date().addingTimeInterval(61))
                    }
                } catch { print(error); exit(1) }
            }
            if result as? Bool == true && cancelledUninstall && FileManager.default.fileExists(atPath:Bundle.main.bundlePath) {
                if !testingMonitor {
                    testingMonitor = true
                    web.evaluateJavaScript("document.querySelector('#watch-downloads').click()",completionHandler:nil)
                    return
                }
                guard FileManager.default.fileExists(atPath:home.appendingPathComponent("watch-recovered").path) else { exit(1) }
                print("Verified an offline download remains pending and recovers after retry.")
                finderTest = true
                let board = NSPasteboard.withUniqueName()
                let file = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("safe-finding.txt")
                board.writeObjects([file as NSURL])
                var issue: NSString?
                (NSApp.delegate as? ScannerApp)?.scanFromFinder(board, userData:nil, error:&issue)
                board.releaseGlobally()
                web.evaluateJavaScript("!document.querySelector('#home').hidden && document.querySelector('#selected-paths').textContent.includes('safe-finding.txt')") { ok, _ in
                    guard issue == nil, ok as? Bool == true else { exit(1) }
                    print("Concurrent scan, pause, quarantine, Homebrew check, scan queue, cleanup selection, Finder selection and restore verified.")
                    FileManager.default.createFile(atPath:home.appendingPathComponent("hold-refresh").path, contents:Data())
                    web.evaluateJavaScript("requestCare('ruleRefresh')",completionHandler:nil)
                }
            }
        }
    }
}
