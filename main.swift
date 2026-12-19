import Cocoa
import WebKit
import SwiftUI

final class ScannerApp: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKScriptMessageHandler {
    private var window: NSWindow!
    private var web: WKWebView!
    private lazy var care = CareController(window: window, send: { [weak self] event in self?.send(event) })
    private struct ScanRequest {
        let id = UUID().uuidString
        let scope: String
        var paths: [String]
        let fromReview: Bool
        var automatic = false
    }
    private let downloads = DownloadWatcher()
    private var retries = DownloadRetries()
    private var activeDownloads: [String]?
    private var lastDownloadCheck: Date?
    private var downloadAccess: Bool?
    private var watchesDownloads: Bool { UserDefaults.standard.bool(forKey:"watchDownloads") }
    private var scanQueue: [ScanRequest] = []
    private var currentScanID = ""
    private var worker: Process? // Non-nil only during a scan.
    private var session: (process: Process, input: FileHandle)?
    private let workerInput = DispatchQueue(label:"MacScanner.workerInput")
    private let historyQueue = DispatchQueue(label:"MacScanner.history", qos:.utility)
    private var historyGeneration = 0
    private let memoryPressure = DispatchSource.makeMemoryPressureSource(eventMask:[.warning, .critical], queue:.main)
    private var retireAfterScan = false
    private var selected: [URL] = []
    private var ready = false
    private var awaitingQuit = false
    private var cancelRequested = false
    private var pauseRequested = false
    private var readingHealth = false
    private var refreshHealthAgain = false
    private let assets = Bundle.main.resourceURL!
    private let history = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("Mac File Scanner/history")
    private var index: URL { assets.appendingPathComponent("ui/index.html") }

    func applicationDidFinishLaunching(_ notification: Notification) {
        memoryPressure.setEventHandler { [weak self] in
            guard let self = self else { return }
            if self.worker == nil { self.closeSession() } else { self.retireAfterScan = true }
        }
        memoryPressure.resume()
        let appMenu = NSMenu()
        let appItem = NSMenuItem()
        appMenu.addItem(appItem)
        let menu = NSMenu()
        let updates = menu.addItem(withTitle: "Check for Mac Scanner Updates…", action: #selector(checkAppUpdate(_:)), keyEquivalent: "")
        updates.target = self
        let review = menu.addItem(withTitle:"Local Checks & Privacy…", action:#selector(showLocalChecks), keyEquivalent:"l")
        review.target = self
        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit Mac Scanner", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = menu
        let editItem = NSMenuItem()
        appMenu.addItem(editItem)
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        let redo = edit.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "z")
        redo.keyEquivalentModifierMask = [.command, .shift]
        edit.addItem(.separator())
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit
        NSApp.mainMenu = appMenu

        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(self, name: "scanner")
        let scanView = ScanWebView(frame: .zero, configuration: config)
        scanView.registerForDraggedTypes([.fileURL])
        scanView.receiveFiles = { [weak self] urls in self?.acceptSelection(urls) ?? false }
        web = scanView
        NSApp.servicesProvider = self
        web.navigationDelegate = self
        web.allowsLinkPreview = false
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 960, height: 641),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        care.didFinish = { [weak self] in self?.finishQuitIfIdle() }
        downloads.onChange = { [weak self] snapshot in self?.receiveDownloads(snapshot) }
        window.title = "Mac Scanner"
        window.minSize = NSSize(width: 610, height: 450)
        window.setFrameAutosaveName("MacFileScanner")
        window.delegate = self
        let content = NSView()
        window.contentView = content
        content.wantsLayer = true
        content.layer?.backgroundColor = NSColor(srgbRed: 252/255, green: 250/255, blue: 246/255, alpha: 1).cgColor
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        let label = NSTextField(labelWithString: version.map { "Version " + $0 } ?? "Version unavailable")
        label.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        label.appearance = NSAppearance(named: .aqua)
        label.textColor = .secondaryLabelColor
        for view in [web as NSView, label] {
            view.translatesAutoresizingMaskIntoConstraints = false
            content.addSubview(view)
        }
        NSLayoutConstraint.activate([
            web.topAnchor.constraint(equalTo: content.topAnchor),
            web.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            web.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            web.bottomAnchor.constraint(equalTo: label.topAnchor, constant: -2),
            label.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -16),
            label.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -8)
        ])
        window.center()
        web.loadFileURL(index, allowingReadAccessTo: index.deletingLastPathComponent())
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func showLocalChecks() {
        guard window.attachedSheet == nil, !awaitingQuit else { return }
        let sheet = NSWindow()
        sheet.styleMask = [.titled]
        sheet.title = "Local checks"
        sheet.contentViewController = NSHostingController(rootView: ReviewPanel { [weak sheet] in
            if let sheet = sheet { sheet.sheetParent?.endSheet(sheet) }
        })
        sheet.setContentSize(NSSize(width:510,height:420))
        window.beginSheet(sheet)
    }

    @objc private func checkAppUpdate(_ sender: NSMenuItem) {
        guard window.attachedSheet == nil else { return }
        sender.isEnabled = false
        let endpoint = URL(string:"https://api.github.com/repos/Mreiffy/mac-scanner/releases/latest")!
        var request = URLRequest(url:endpoint, cachePolicy:.reloadIgnoringLocalCacheData, timeoutInterval:20)
        request.setValue("application/vnd.github+json", forHTTPHeaderField:"Accept")
        URLSession.shared.dataTask(with:request) { data, response, _ in
            let code = (response as? HTTPURLResponse)?.statusCode
            let release = data.flatMap { try? JSONSerialization.jsonObject(with:$0) as? [String:Any] }
            DispatchQueue.main.async {
                sender.isEnabled = true
                guard self.window.attachedSheet == nil else { return }
                let alert = NSAlert()
                let installed = Bundle.main.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String ?? ""
                alert.messageText = "Mac Scanner updates"
                var download: URL?
                if code == 404 {
                    alert.informativeText = "No public Mac Scanner release is available yet. Installed version: " + installed
                } else if code == 200, let tag = release?["tag_name"] as? String,
                          tag.range(of:"^v[0-9]+([.][0-9]+){1,2}$", options:.regularExpression) != nil {
                    let version = String(tag.dropFirst())
                    #if arch(arm64)
                    let arch = "arm64"
                    #else
                    let arch = "x86_64"
                    #endif
                    let filename = "Mac-Scanner-" + version + "-" + arch + ".dmg"
                    let assets = release?["assets"] as? [[String:Any]] ?? []
                    if installed.compare(version, options:.numeric) != .orderedAscending {
                        alert.informativeText = "You’re running version " + installed + ". No newer release is available."
                    } else if assets.contains(where:{ $0["name"] as? String == filename }) {
                        download = URL(string:"https://github.com/Mreiffy/mac-scanner/releases/download/" + tag + "/" + filename)
                        alert.informativeText = "Version " + version + " is available. Download the disk image, quit Mac Scanner, and replace the app in its installation folder."
                    } else { alert.informativeText = "A disk image for this Mac is not available for version " + version + "." }
                } else { alert.informativeText = "GitHub could not confirm the latest release. Try again when you’re online." }
                if download != nil { alert.addButton(withTitle:"Download update") }
                alert.addButton(withTitle:"Close")
                alert.beginSheetModal(for:self.window) { choice in
                    if let url = download, choice == .alertFirstButtonReturn { NSWorkspace.shared.open(url) }
                }
            }
        }.resume()
    }

    @discardableResult
    private func acceptSelection(_ urls: [URL]) -> Bool {
        guard !urls.isEmpty, urls.allSatisfy({ $0.isFileURL }) else { return false }
        if ready && (care.removingSelf || awaitingQuit) {
            send(["event":"careNotice","message":"Mac Scanner is closing. Reopen it to select Finder items."])
            return false
        }
        selected = ready ? urls : selected + urls
        if ready {
            send(["event":"selection", "items":selected.map { $0.path }])
            window.makeKeyAndOrderFront(nil)
        }
        return true
    }

    func application(_ sender: NSApplication, open urls: [URL]) { acceptSelection(urls) }

    @objc func scanFromFinder(_ pasteboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        var urls = pasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly:true]) as? [URL] ?? []
        if urls.isEmpty, let paths = pasteboard.propertyList(forType: NSPasteboard.PasteboardType("NSFilenamesPboardType")) as? [String] {
            urls = paths.filter { $0.hasPrefix("/") }.map { URL(fileURLWithPath:$0) }
        }
        if acceptSelection(urls) { NSApp.activate(ignoringOtherApps:true) }
        else { error.pointee = "Finish the current operation, then select files or folders again." }
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let local = action.request.url?.standardizedFileURL == index.standardizedFileURL
        decisionHandler(local && action.targetFrame?.isMainFrame == true ? .allow : .cancel)
    }

    private func send(_ event: [String: Any]) {
        // WebKit serializes native values as arguments; filenames never become script source.
        web.callAsyncJavaScript("window.receiveScanner(event)", arguments: ["event": event], in: nil, in: .page) { _ in }
    }

    private func scanError(_ message: String) { send(["event":"scanError", "message":message]) }
    private func error(_ message: String) { send(["event": "error", "message": message]) }

    private func sendDefinitionHealth() {
        if readingHealth { refreshHealthAgain = true; return }
        readingHealth = true
        let script = assets.appendingPathComponent("scanner.py").path
        DispatchQueue.global(qos: .utility).async {
            let task = Process(), output = Pipe()
            task.executableURL = WorkerRuntime.python
            task.arguments = ["-I", "-B", script, "health"]
            task.standardOutput = output
            var event: [String: Any] = ["event": "definitionHealth", "unavailable": true]
            do {
                try task.run()
                let data = output.fileHandleForReading.readDataToEndOfFile()
                task.waitUntilExit()
                if task.terminationStatus == 0, let health = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    event = ["event": "definitionHealth", "value": health]
                }
            } catch { /* The window shows a health-read error and still permits a fresh scan. */ }
            let result = event
            DispatchQueue.main.async {
                self.readingHealth = false
                if self.refreshHealthAgain {
                    self.refreshHealthAgain = false
                    self.sendDefinitionHealth()
                } else { self.send(result) }
            }
        }
    }

    private func report(_ id: String) -> [String: Any]? {
        guard UUID(uuidString: id) != nil, id.count == 36 else { return nil }
        let url = history.appendingPathComponent(id).appendingPathExtension("json")
        guard let data = try? Data(contentsOf: url),
              var value = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              value["id"] as? String == id else { return nil }
        let ledger = history.deletingLastPathComponent().appendingPathComponent("finding-actions")
            .appendingPathComponent(id).appendingPathExtension("json")
        if FileManager.default.fileExists(atPath: ledger.path) {
            if let data = try? Data(contentsOf: ledger),
               let statuses = try? JSONDecoder().decode([String:String].self, from: data) {
                value["actions"] = statuses
            } else { value["actionHistoryUnavailable"] = true }
        }
        return value
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        guard ready else { return }
        sendHistory()
        sendDefinitionHealth()
    }

    private func sendHistory() {
        historyGeneration += 1
        let generation = historyGeneration
        let directory = history
        historyQueue.async {
            let keys: Set<URLResourceKey> = [.contentModificationDateKey]
            let files = (try? FileManager.default.contentsOfDirectory(at:directory, includingPropertiesForKeys:Array(keys))) ?? []
            let dated = files.filter { $0.pathExtension == "json" }.map { url in
                (url, (try? url.resourceValues(forKeys:keys).contentModificationDate) ?? Date.distantPast)
            }
            var rows = [[String:Any]]()
            for pair in dated.sorted(by: { $0.1 > $1.1 }) {
                let id = pair.0.deletingPathExtension().lastPathComponent
                guard let r = self.report(id) else { continue }
                var row = r.filter { ["id","scope","automatic","state","checked","detections","skipped","finished","actions","actionHistoryUnavailable"].contains($0.key) }
                if let timing = r["timing"] as? [String:Any], let bytes = timing["bytes"] as? NSNumber {
                    row["checkedBytes"] = bytes
                }
                if r["scope"] as? String == "custom", let roots = r["roots"] as? [String], let first = roots.first {
                    row["first"] = (first as NSString).lastPathComponent
                    row["count"] = roots.count
                }
                rows.append(row)
                if rows.count == 30 { break }
            }
            let items = rows
            DispatchQueue.main.async {
                if self.historyGeneration == generation { self.send(["event":"history", "items":items]) }
            }
        }
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame, message.webView === web,
              message.frameInfo.request.url?.standardizedFileURL == index.standardizedFileURL,
              let body = message.body as? [String: Any], let action = body["action"] as? String else { return }
        if (awaitingQuit || care.removingSelf) && ["care","start","retryReport","choose","schedule","watchDownloads"].contains(action) {
            if action == "care" { send(["event":"careError", "op":body["op"] ?? "", "requestID":body["requestID"] ?? "", "message":"Mac Scanner is closing."]) }
            else { error("Mac Scanner is closing.") }
            return
        }
        switch action {
        case "ready":
            if !ready && watchesDownloads { downloads.setEnabled(true) }
            ready = true
            sendDownloadStatus()
            sendHistory()
            sendDefinitionHealth()
            send(DailyScan.status())
            if !selected.isEmpty { send(["event":"selection", "items":selected.map { $0.path }]) }
        case "localChecks": showLocalChecks()
        case "scheduleStatus": send(DailyScan.status())
        case "watchDownloads":
            guard let enabled = body["enabled"] as? Bool else { return }
            guard enabled != watchesDownloads else { sendDownloadStatus(); return }
            UserDefaults.standard.set(enabled, forKey:"watchDownloads")
            activeDownloads = nil
            lastDownloadCheck = nil
            retries = DownloadRetries()
            downloadAccess = nil
            downloads.setEnabled(enabled)
            if !enabled && scanQueue.contains(where: { $0.automatic }) {
                scanQueue.removeAll { $0.automatic }
                sendQueue()
            }
            sendDownloadStatus()
        case "schedule":
            guard let enabled = body["enabled"] as? Bool else { return }
            do {
                if enabled { try DailyScan.service.register() } else { try DailyScan.service.unregister() }
            } catch { self.error(error.localizedDescription) }
            send(DailyScan.status())
        case "history": sendHistory()
        case "retryReport":
            guard let id = body["id"] as? String, let saved = report(id),
                  let scope = saved["scope"] as? String,
                  ["quick","recent","full","home","custom"].contains(scope), let roots = saved["roots"] as? [String],
                  scope != "custom" || (!roots.isEmpty && roots.allSatisfy({ $0.hasPrefix("/") })) else {
                error("The scan could not restart. Select the items again."); return
            }
            let automatic = saved["automatic"] as? Bool == true
            if automatic {
                let folder = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads")
                guard scope == "custom", roots.allSatisfy({ URL(fileURLWithPath:$0).deletingLastPathComponent().path == folder.path }) else {
                    error("Select the downloaded files again."); return
                }
                let paths = Set(roots)
                guard paths.isDisjoint(with:retries.pending), paths.isDisjoint(with:activeDownloads ?? []),
                      !scanQueue.contains(where:{ $0.automatic && !paths.isDisjoint(with:$0.paths) }) else {
                    error("A check for these downloads is already pending. See New downloads for status."); return
                }
                retries.forget(roots)
                sendDownloadStatus()
            }
            enqueueScan(scope:scope, paths:scope == "custom" ? roots : [], automatic:automatic)
        case "definitionHealth": sendDefinitionHealth()
        case "care":
            care.handle(body, scanning:worker != nil || !scanQueue.isEmpty) { self.enqueueScan(scope:"quick", fromReview:true) }
        case "choose":
            let panel = NSOpenPanel()
            panel.canChooseDirectories = true
            panel.canChooseFiles = true
            panel.allowsMultipleSelection = true
            panel.resolvesAliases = false
            panel.prompt = "Use selection"
            panel.message = "Choose files, folders, or both. Hold Command to select more than one item."
            panel.beginSheetModal(for: window) { response in
                if response == .OK {
                    self.selected = panel.urls
                    self.send(["event": "selection", "items": panel.urls.map { $0.path }])
                }
            }
        case "start":
            guard let scope = body["scope"] as? String, ["quick", "recent", "full", "home", "custom"].contains(scope) else {
                error("Choose a scan mode and try again.")
                return
            }
            guard scope != "custom" || !selected.isEmpty else { error("Choose at least one item."); return }
            enqueueScan(scope:scope, paths:scope == "custom" ? selected.map { $0.path } : [])
        case "removeQueued":
            if let id = body["id"] as? String, let index = scanQueue.firstIndex(where:{ $0.id == id }) {
                let removed = scanQueue.remove(at:index)
                if removed.automatic { retries.forget(removed.paths) }
                sendQueue()
            }
        case "cancel":
            guard body["id"] as? String == currentScanID, worker != nil else { return }
            cancelRequested = true
            if worker?.isRunning == true { worker?.terminate() }
        case "pause":
            guard !awaitingQuit, body["id"] as? String == currentScanID, let paused = body["paused"] as? Bool else { return }
            setPaused(paused)
        case "report":
            if let id = body["id"] as? String, let r = report(id) { send(["event": "savedReport", "report": r]) }
            else { error("This report is no longer available.") }
        case "selectIssue", "selectFinding":
            guard let id = body["id"] as? String, let i = body["index"] as? Int,
                  let issues = report(id)?[action == "selectIssue" ? "issues" : "findings"] as? [[String: Any]], issues.indices.contains(i),
                  let path = issues[i]["path"] as? String, path.hasPrefix("/") else {
                error("The saved item is unavailable. Choose its current location in Files & folders.")
                return
            }
            selected = [URL(fileURLWithPath: path)]
            send(["event": "selection", "items": [path]])
        case "reveal":
            guard let id = body["id"] as? String, let i = body["index"] as? Int,
                  let matches = report(id)?["findings"] as? [[String: Any]], matches.indices.contains(i),
                  let path = matches[i]["path"] as? String else { return }
            if FileManager.default.fileExists(atPath: path) {
                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
            } else { error("This item is no longer at the scanned location.") }
        default: break
        }
    }

    private func closeSession() {
        if let input = session?.input {
            // EOF releases the private engine and exits the window worker.
            workerInput.async { try? input.close() }
        }
        session = nil
    }

    private func makeSession() throws -> (process: Process, input: FileHandle) {
        let task = Process()
        task.executableURL = WorkerRuntime.python
        #if SCANNER_UI_TEST
        let script = "window_worker.py"
        #else
        let script = "scanner.py"
        #endif
        task.arguments = ["-I", "-B", assets.appendingPathComponent(script).path, "--window-session"]
        let out = Pipe(), input = Pipe()
        task.standardOutput = out
        task.standardInput = input
        task.standardError = FileHandle.standardError
        _ = fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        try task.run()
        DispatchQueue.global(qos:.userInitiated).async {
            var buffer = Data()
            let reader = out.fileHandleForReading
            while true {
                let chunk = reader.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                while let newline = buffer.firstIndex(of:10) {
                    let line = Data(buffer[..<newline])
                    buffer.removeSubrange(...newline)
                    guard let event = try? JSONSerialization.jsonObject(with:line) as? [String:Any] else { continue }
                    DispatchQueue.main.async {
                        if event["event"] as? String == "idle" {
                            // clamd has released its database. Retain the small in-memory
                            // Quick Scan index until quit or memory pressure.
                            return
                        }
                        guard self.worker === task else { return }
                        self.send(event)
                        if event["event"] as? String == "result" {
                            self.worker = nil
                            self.finishDownloads(event["report"] as? [String:Any])
                            let cancelled = (event["report"] as? [String:Any])?["state"] as? String == "cancelled"
                            let keptChecks = cancelled && event["canReverify"] as? Bool == true
                            if ((cancelled || self.cancelRequested) && !keptChecks) || self.retireAfterScan || self.awaitingQuit {
                                self.closeSession()
                            }
                            self.sendHistory()
                            self.sendDefinitionHealth()
                            self.advanceQueue()
                        }
                    }
                }
            }
            task.waitUntilExit()
            DispatchQueue.main.async {
                if self.session?.process === task { self.closeSession() }
                if self.worker === task {
                    self.worker = nil
                    self.finishDownloads(nil)
                    self.scanError(self.cancelRequested ? "Scan cancelled." : "The scanner stopped before saving a result. Start the scan again.")
                    self.advanceQueue()
                }
            }
        }
        return (task, input.fileHandleForWriting)
    }

    private func sendQueue() {
        send(["event":"scanQueue", "items":scanQueue.map {
            ["id":$0.id, "scope":$0.scope, "first":$0.paths.first ?? "", "count":$0.paths.count, "automatic":$0.automatic] as [String:Any]
        }])
        if watchesDownloads { sendDownloadStatus() }
    }

    func receiveDownloads(_ snapshot: DownloadSnapshot?, now: Date = Date()) {
        guard watchesDownloads, !awaitingQuit, !care.removingSelf else { return }
        let previous = downloadAccess
        let waiting = retries.pending.count, failed = retries.exhausted.count
        downloadAccess = snapshot != nil
        if let snapshot = snapshot {
            let ready = retries.collect(snapshot,now:now)
            if !ready.isEmpty { queueDownloads(ready); return }
        }
        if previous != downloadAccess || waiting != retries.pending.count || failed != retries.exhausted.count {
            sendDownloadStatus()
        }
    }

    private func sendDownloadStatus() {
        var status: [String:Any] = ["event":"downloadStatus", "enabled":watchesDownloads,
              "state":downloadAccess.map { $0 ? "ready" : "denied" } ?? "starting",
              "pending":retries.pending.count, "unchecked":retries.exhausted.count,
              "checking":activeDownloads?.count ?? 0,
              "queued":scanQueue.filter { $0.automatic }.reduce(0) { $0 + $1.paths.count }]
        if let date = lastDownloadCheck { status["lastCheck"] = ISO8601DateFormatter().string(from:date) }
        if let due = retries.retryAt { status["retryAt"] = ISO8601DateFormatter().string(from:due) }
        send(status)
    }

    private func finishDownloads(_ report: [String:Any]?) {
        guard let paths = activeDownloads else { return }
        activeDownloads = nil
        defer { sendDownloadStatus() }
        guard watchesDownloads, !awaitingQuit, !cancelRequested, report?["state"] as? String != "cancelled" else {
            retries.forget(paths)
            return
        }
        let failure = report?["definition_failure"] as? [String:Any]
        guard report == nil || failure != nil else {
            if report?["state"] as? String == "finished", report?["checked"] as? Int == paths.count,
               report?["skipped"] as? Int == 0 { lastDownloadCheck = Date() }
            retries.forget(paths)
            return
        }
        let cooldown = (failure?["retry_after"] as? String).flatMap { ISO8601DateFormatter().date(from:$0) }
        let queued = scanQueue.filter { $0.automatic }.flatMap { $0.paths }
        if !queued.isEmpty {
            scanQueue.removeAll { $0.automatic }
            sendQueue()
        }
        retries.failed(paths, queued:queued, after:cooldown)
    }

    private func queueDownloads(_ paths: [String]) {
        guard watchesDownloads else { return }
        if let index = scanQueue.firstIndex(where:{ $0.automatic }) {
            let known = Set(scanQueue[index].paths)
            scanQueue[index].paths.append(contentsOf:paths.filter { !known.contains($0) })
            sendQueue()
        } else {
            let scan = ScanRequest(scope:"custom", paths:paths, fromReview:false, automatic:true)
            if worker == nil && scanQueue.isEmpty {
                launch(scan, queued:true) // Background scans never change the visible page.
            } else {
                // Give settled downloads the next slot, but let a waiting
                // manual scan through between consecutive download batches.
                scanQueue.insert(scan, at:activeDownloads == nil ? 0 : min(1, scanQueue.count))
                sendQueue()
            }
        }
    }

    private func enqueueScan(scope: String, paths: [String] = [], fromReview: Bool = false, automatic: Bool = false) {
        let request = ScanRequest(scope:scope, paths:paths, fromReview:fromReview, automatic:automatic)
        if worker != nil || !scanQueue.isEmpty {
            scanQueue.append(request)
            sendQueue()
        } else { launch(request, queued:false) }
    }

    private func advanceQueue() {
        guard worker == nil else { return }
        if scanQueue.isEmpty { finishQuitIfIdle(); return }
        let next = scanQueue.removeFirst()
        sendQueue()
        launch(next, queued:true)
    }

    private func finishQuitIfIdle() {
        if awaitingQuit && !care.busy && worker == nil && scanQueue.isEmpty {
            closeSession()
            NSApp.reply(toApplicationShouldTerminate:true)
        }
    }

    private func setPaused(_ paused: Bool) {
        guard !cancelRequested, let current = session, worker === current.process,
              var data = try? JSONSerialization.data(withJSONObject:["id":currentScanID, "paused":paused]) else { return }
        pauseRequested = paused
        data.append(10)
        writeWorker(data, to:current)
    }

    private func writeWorker(_ data: Data, to current: (process: Process, input: FileHandle)) {
        let id = currentScanID
        workerInput.async {
            do { try current.input.write(contentsOf:data) }
            catch {
                DispatchQueue.main.async {
                    if self.currentScanID == id && self.worker === current.process && current.process.isRunning {
                        current.process.terminate()
                    }
                }
            }
        }
    }

    private func launch(_ scan: ScanRequest, queued: Bool) {
        currentScanID = scan.id
        activeDownloads = scan.automatic && watchesDownloads ? scan.paths : nil
        if activeDownloads != nil { sendDownloadStatus() }
        cancelRequested = false
        pauseRequested = false
        send(["event":"scanStarted", "id":scan.id, "scope":scan.scope, "queued":queued, "fromReview":scan.fromReview, "automatic":scan.automatic])
        do {
            var message: [String:Any] = ["id":scan.id, "scope":scan.scope, "paths":scan.paths]
            if scan.automatic { message["automatic"] = true }
            var request = try JSONSerialization.data(withJSONObject:message)
            request.append(10)
            if session?.process.isRunning != true {
                closeSession()
                session = try makeSession()
            }
            guard let current = session else { return }
            worker = current.process
            retireAfterScan = false
            writeWorker(request, to:current)
        } catch {
            finishDownloads(nil)
            scanError("Could not start the scan worker. Check the app installation and try again.")
            DispatchQueue.main.async { self.advanceQueue() }
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        NSApp.terminate(nil)
        return false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if awaitingQuit { return .terminateLater }
        guard care.busy || worker != nil || !scanQueue.isEmpty else { closeSession(); return .terminateNow }
        let drain = care.hasUserTasks || !scanQueue.isEmpty
        let promptedScan = currentScanID
        if drain || worker != nil {
            let alert = NSAlert()
            alert.messageText = drain ? "Quit after your tasks finish?" : "Cancel this scan and quit?"
            alert.informativeText = drain ? "Mac Scanner will resume any paused scan and finish your tasks before closing." : "Your files will stay in place."
            alert.addButton(withTitle: "Keep working")
            alert.addButton(withTitle: drain ? "Finish tasks and quit" : "Cancel scan and quit")
            guard alert.runModal() == .alertSecondButtonReturn else { return .terminateCancel }
        }
        if !care.busy && worker == nil && scanQueue.isEmpty { closeSession(); return .terminateNow }
        awaitingQuit = true
        care.stopRefreshes()
        if drain && pauseRequested { setPaused(false) }
        if !drain, promptedScan == currentScanID, let process = worker, process.isRunning {
            cancelRequested = true
            process.terminate()
        }
        return .terminateLater
    }
}

if CommandLine.arguments == [CommandLine.arguments[0], "--scheduled-quick"] { exit(DailyScan.run()) }

let app = NSApplication.shared
let delegate = ScannerApp()
app.delegate = delegate
app.setActivationPolicy(.regular)
#if SCANNER_UI_TEST
verifyScannerWindow()
#endif
app.run()
