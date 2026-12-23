import Cocoa
import WebKit
import SwiftUI

final class ScannerApp: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKScriptMessageHandler {
    private var window: NSWindow!
    private var web: WKWebView!
    private lazy var care = CareController(window: window, send: { [weak self] event in self?.send(event) })
    #if SCANNER_UI_TEST
    var testCare: CareController { care }
    #endif
    private struct ScanRequest {
        let id = UUID().uuidString
        let scope: String
        var paths: [String]
        let fromReview: Bool
        var automatic = false
    }
    private let appUpdates = AppUpdates()
    private let protection = ProtectionMenu()
    private let alerts = ProtectionAlerts()
    private var deferredPage: String?
    private var downloadWarning = false
    private let downloads = DownloadWatcher()
    private var retries = DownloadRetries()
    private var activeDownloads: [String]?
    private var priorityDownloads: ScanRequest?
    private var manualScan = false
    private var canLendEngine = false
    private var lastDownloadCheck: Date?
    private var downloadAccess: Bool?
    private var watchesDownloads: Bool { UserDefaults.standard.bool(forKey:"watchDownloads") }
    private var keepReady: Bool { UserDefaults.standard.bool(forKey:"keepReady") }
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
    private var hiddenProgress: [String:Any]?
    private var refreshHealthAgain = false
    private let assets = Bundle.main.resourceURL!
    private let history = ScanHistory(directory:FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("Mac File Scanner/history"))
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
        appUpdates.add(to:menu)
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
        protection.open = { [weak self] page in self?.showWindow(page) }
        alerts.open = protection.open
        alerts.status = { [weak self] in self?.send($0) }
        alerts.start()
        care.watchAlert = { [weak self] in self?.callAttention($0) }
        NSWorkspace.shared.notificationCenter.addObserver(self, selector:#selector(didWake),
            name:NSWorkspace.didWakeNotification, object:nil)
        NotificationCenter.default.addObserver(self, selector:#selector(didWake),
            name:.NSSystemClockDidChange, object:nil)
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
        let login = OpenAtLogin.backgroundLaunch(event:NSAppleEventManager.shared().currentAppleEvent,
            monitoring:watchesDownloads || care.hasEnabledWatches)
        if !login || !selected.isEmpty {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
        }
        appUpdates.notify = { [weak self] event in
            guard let self = self, self.ready else { return }
            self.send(event)
        }
        appUpdates.start(on:window) { [weak self] in self?.showWindow() }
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
        // Keep the newest counters while monitoring from the menu bar. Never
        // throttle worker commands, progress-dependent scheduling or results.
        switch event["event"] as? String {
        case "progress":
            if !window.isVisible || window.isMiniaturized {
                hiddenProgress = event
                return
            }
            hiddenProgress = nil
        case "result", "scanError", "phase": hiddenProgress = nil
        default: break
        }
        protection.receive(event)
        if event["op"] as? String == "definitionRefresh", event["event"] as? String != "careProgress" {
            sendDefinitionHealth()
        }
        // WebKit serializes native values as arguments; filenames never become script source.
        web.callAsyncJavaScript("window.receiveScanner(event)", arguments: ["event": event], in: nil, in: .page) { _ in }
    }

    func windowDidBecomeKey(_ notification: Notification) { showPendingProgress() }
    func windowDidDeminiaturize(_ notification: Notification) { showPendingProgress() }

    private func showPendingProgress() {
        if let event = hiddenProgress { send(event) }
    }

    private func scanError(_ message: String) { send(["event":"scanError", "message":message]) }
    private func error(_ message: String) { send(["event": "error", "message": message]) }

    // Read the identity from this process once, on the health worker queue.
    private static let buildInfo: [String:Any] = [
        "number":Bundle.main.object(forInfoDictionaryKey:"CFBundleVersion") as? String ?? "",
        "arch":UpdateRelease.arch,
        "developerID":(try? UpdateRelease.publisher()) != nil
    ]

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
            event["build"] = Self.buildInfo
            if let disk = try? FileManager.default.attributesOfFileSystem(forPath:NSHomeDirectory()),
               let total = disk[.systemSize] as? NSNumber, let free = disk[.systemFreeSize] as? NSNumber {
                event["disk"] = ["total":total.int64Value,"free":free.int64Value]
            }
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

    func applicationDidBecomeActive(_ notification: Notification) {
        guard ready else { return }
        sendHistory()
        sendDefinitionHealth()
        publishSchedule()
        if watchesDownloads && downloadAccess == false { downloads.refresh() }
    }

    private func publishSchedule() {
        send(DailyScan.status())
        send(OpenAtLogin.status())
        alerts.refresh()
    }

    private func callAttention(_ notice: ProtectionNotice) {
        guard !NSApp.isActive || !window.isVisible || window.isMiniaturized else { return }
        let fallback = { _ = NSApp.requestUserAttention(.informationalRequest) }
        if alerts.available { ProtectionAlerts.post(notice, failure:fallback) }
        else { fallback() }
    }

    private func sendHistory() {
        historyGeneration += 1
        let generation = historyGeneration
        historyQueue.async {
            let snapshot = try? self.history.summaries()
            DispatchQueue.main.async {
                guard self.historyGeneration == generation else { return }
                self.send(["event":"history", "items":snapshot?.rows ?? [],
                           "incomplete":snapshot?.incomplete ?? true])
            }
        }
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame, message.webView === web,
              message.frameInfo.request.url?.standardizedFileURL == index.standardizedFileURL,
              let body = message.body as? [String: Any], let action = body["action"] as? String else { return }
        if (awaitingQuit || care.removingSelf) && ["care","start","retryReport","choose","schedule","openAtLogin","watchDownloads","keepReady","appUpdate","protectionAlerts","interfaceMode"].contains(action) {
            if action == "care" { send(["event":"careError", "op":body["op"] ?? "", "requestID":body["requestID"] ?? "", "message":"Mac Scanner is closing."]) }
            else { error("Mac Scanner is closing.") }
            return
        }
        switch action {
        case "ready":
            send(["event":"interfaceMode","advanced":UserDefaults.standard.bool(forKey:"advancedMode")])
            if !ready && watchesDownloads { downloads.setEnabled(true) }
            if !ready { care.startProtection() }
            ready = true
            appUpdates.publish()
            send(["event":"enginePolicy","enabled":keepReady])
            sendDownloadStatus()
            sendHistory()
            sendDefinitionHealth()
            publishSchedule()
            if !selected.isEmpty { send(["event":"selection", "items":selected.map { $0.path }]) }
            if let page = deferredPage {
                deferredPage = nil
                showWindow(page)
            }
        case "interfaceMode":
            guard let advanced = body["advanced"] as? Bool else { return }
            UserDefaults.standard.set(advanced, forKey:"advancedMode")
        case "protectionAlerts":
            if let enabled = body["enabled"] as? Bool { alerts.setEnabled(enabled) }
        case "appUpdate":
            switch body["op"] as? String {
            case "check": appUpdates.manual()
            case "daily":
                if let enabled = body["enabled"] as? Bool { appUpdates.setDaily(enabled) }
                else { appUpdates.toggle() }
            case "onQuit": appUpdates.toggleInstall()
            default: break
            }
        case "localChecks": showLocalChecks()
        case "scheduleStatus":
            publishSchedule()
        case "openAtLogin":
            guard let enabled = body["enabled"] as? Bool else { return }
            do { try OpenAtLogin.set(enabled) } catch {
                self.error("Could not change Open at login. Review Mac Scanner in System Settings → Login Items.")
            }
            var status = OpenAtLogin.status()
            status["requested"] = enabled
            send(status)
        case "keepReady":
            guard let enabled = body["enabled"] as? Bool else { return }
            UserDefaults.standard.set(enabled, forKey:"keepReady")
            if !enabled {
                if worker == nil { closeSession() } else { retireAfterScan = true }
            }
            send(["event":"enginePolicy","enabled":keepReady])
        case "watchDownloads":
            guard let enabled = body["enabled"] as? Bool else { return }
            guard enabled != watchesDownloads else { sendDownloadStatus(); return }
            UserDefaults.standard.set(enabled, forKey:"watchDownloads")
            if !enabled { care.stopIncomingSkills() }
            activeDownloads = nil
            priorityDownloads = nil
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
                let state = DailyScan.service.status
                if enabled != (state == .enabled || state == .requiresApproval) {
                    if enabled { try DailyScan.service.register() } else { try DailyScan.service.unregister() }
                }
            } catch { self.error("Could not change the daily scan. Review Mac Scanner in System Settings → Login Items.") }
            var status = DailyScan.status()
            status["requested"] = enabled
            send(status)
        case "history": sendHistory()
        case "retryReport":
            guard let id = body["id"] as? String, let saved = history.report(id),
                  let scope = saved["scope"] as? String,
                  ["quick","recent","full","home","custom"].contains(scope), let roots = saved["roots"] as? [String],
                  scope != "custom" || (!roots.isEmpty && roots.allSatisfy({ $0.hasPrefix("/") })) else {
                error("The scan could not restart. Select the items again."); return
            }
            if saved["beforeOpening"] as? Bool == true {
                error("Use Scan before opening to select the file again.")
                return
            }
            let automatic = saved["automatic"] as? Bool == true
            if automatic {
                let folder = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads")
                guard scope == "custom", roots.allSatisfy({ URL(fileURLWithPath:$0).deletingLastPathComponent().path == folder.path }) else {
                    error("Select the downloaded files again."); return
                }
                let paths = Set(roots)
                guard paths.isDisjoint(with:retries.pending), paths.isDisjoint(with:activeDownloads ?? []),
                      paths.isDisjoint(with:priorityDownloads?.paths ?? []),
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
            if let id = body["id"] as? String, let r = history.report(id) { send(["event": "savedReport", "report": r]) }
            else { error("This report is no longer available.") }
        case "selectIssue", "selectFinding":
            guard let id = body["id"] as? String, let i = body["index"] as? Int,
                  let issues = history.report(id)?[action == "selectIssue" ? "issues" : "findings"] as? [[String: Any]], issues.indices.contains(i),
                  let path = issues[i]["path"] as? String, path.hasPrefix("/") else {
                error("The saved item is unavailable. Choose its current location in Files & folders.")
                return
            }
            selected = [URL(fileURLWithPath: path)]
            send(["event": "selection", "items": [path]])
        case "reveal":
            guard let id = body["id"] as? String, let i = body["index"] as? Int,
                  let matches = history.report(id)?["findings"] as? [[String: Any]], matches.indices.contains(i),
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
                        if event["event"] as? String == "downloadReport" {
                            self.receivePriority(event)
                            return
                        }
                        if event["event"] as? String == "progress" && self.manualScan {
                            self.canLendEngine = event["engineReady"] as? Bool == true
                            self.prioritizeDownloads()
                        }
                        if event["event"] as? String == "result" {
                            var result = event
                            if let rechecked = result.removeValue(forKey:"recheckedDownloads") as? [Int],
                               self.watchesDownloads, !self.cancelRequested,
                               self.retries.resolveManualCheck(rechecked) {
                                self.sendDownloadStatus()
                            }
                            self.send(result)
                            self.recoverPriority()
                            self.worker = nil
                            if let report = event["report"] as? [String:Any], let notice = ProtectionNotice.scan(report),
                               self.alerts.available || (report["automatic"] as? Bool == true && notice == .detection) {
                                self.callAttention(notice)
                            }
                            self.finishDownloads(event["report"] as? [String:Any])
                            let cancelled = (event["report"] as? [String:Any])?["state"] as? String == "cancelled"
                            let keptChecks = cancelled && event["canReverify"] as? Bool == true
                            if ((cancelled || self.cancelRequested) && !keptChecks) || self.retireAfterScan || self.awaitingQuit {
                                self.closeSession()
                            }
                            self.sendHistory()
                            self.sendDefinitionHealth()
                            self.advanceQueue()
                        } else { self.send(event) }
                    }
                }
            }
            task.waitUntilExit()
            DispatchQueue.main.async {
                if self.session?.process === task { self.closeSession() }
                if self.worker === task {
                    self.recoverPriority()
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
            // Don't wait for ClamAV updates or rescan the same batch on an
            // antivirus retry. The AI pass reads only local files and reports.
            if !snapshot.ready.isEmpty { care.checkIncomingSkills(snapshot) }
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
              "checking":priorityDownloads?.paths.count ?? activeDownloads?.count ?? 0,
              "priority":priorityDownloads != nil,
              "queued":scanQueue.filter { $0.automatic }.reduce(0) { $0 + $1.paths.count }]
        if let date = lastDownloadCheck { status["lastCheck"] = ISO8601DateFormatter().string(from:date) }
        if let due = retries.retryAt { status["retryAt"] = ISO8601DateFormatter().string(from:due) }
        let problem = watchesDownloads && (downloadAccess == false || !retries.exhausted.isEmpty)
        if problem && !downloadWarning && alerts.available { callAttention(.downloads) }
        downloadWarning = problem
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

    // Reserve a small settled batch. The window worker accepts it only at a
    // safe checkpoint and uses the existing engine after another definition check.
    private func prioritizeDownloads() {
        guard manualScan, canLendEngine, watchesDownloads, !cancelRequested, !awaitingQuit,
              priorityDownloads == nil, let current = session, worker === current.process,
              let next = scanQueue.first, next.automatic, !next.paths.isEmpty else { return }
        // Match the worker's eight-file limit. Keep the queued ID for removal
        // and give each in-flight batch its own ID for replies and recovery.
        let batch = ScanRequest(scope:next.scope, paths:Array(next.paths.prefix(8)),
                                fromReview:next.fromReview, automatic:true)
        guard var data = try? JSONSerialization.data(withJSONObject:[
            "id":currentScanID, "batch":batch.id, "priorityDownloads":batch.paths
        ] as [String:Any]) else { return }
        if batch.paths.count == next.paths.count { scanQueue.removeFirst() }
        else { scanQueue[0].paths.removeFirst(batch.paths.count) }
        priorityDownloads = batch
        sendQueue()
        data.append(10)
        writeWorker(data, to:current)
    }

    private func recoverPriority() {
        // The foreground job can finish or be cancelled before the worker
        // reads the control. Never lose that batch or run a stale control.
        manualScan = false
        canLendEngine = false
        guard let batch = priorityDownloads else { return }
        priorityDownloads = nil
        if watchesDownloads { queueDownloads(batch.paths) }
    }

    private func receivePriority(_ event: [String:Any]) {
        guard let report = event["report"] as? [String:Any] else {
            if let batch = priorityDownloads, event["id"] as? String == batch.id { recoverPriority() }
            return
        }
        if let batch = priorityDownloads, event["id"] as? String == batch.id {
            priorityDownloads = nil
            activeDownloads = batch.paths
            finishDownloads(report)
            // Paused scans emit no progress events to start the next batch.
            if report["state"] as? String == "finished" { prioritizeDownloads() }
        }
        send(event)
        if let notice = ProtectionNotice.scan(report), alerts.available || notice == .detection { callAttention(notice) }
        sendHistory()
        sendDefinitionHealth()
    }

    private func queueDownloads(_ paths: [String]) {
        guard watchesDownloads else { return }
        defer { prioritizeDownloads() }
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
        manualScan = !scan.automatic
        canLendEngine = false
        activeDownloads = scan.automatic && watchesDownloads ? scan.paths : nil
        if activeDownloads != nil { sendDownloadStatus() }
        cancelRequested = false
        pauseRequested = false
        send(["event":"scanStarted", "id":scan.id, "scope":scan.scope, "queued":queued, "fromReview":scan.fromReview, "automatic":scan.automatic])
        do {
            var message: [String:Any] = ["id":scan.id, "scope":scan.scope, "paths":scan.paths]
            if scan.automatic { message["automatic"] = true }
            else if watchesDownloads && !retries.exhausted.isEmpty {
                let missed = retries.beginManualCheck()
                if !missed.isEmpty { message["recheckDownloads"] = missed }
            }
            if keepReady { message["keepReady"] = true }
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

    @objc private func didWake() {
        guard ready, !awaitingQuit, !care.removingSelf else { return }
        appUpdates.checkIfDue()
        if watchesDownloads { downloads.refresh() }
        care.pollProtection()
    }

    private func showWindow(_ page: String = "open") {
        guard !awaitingQuit else { return }
        if window.isMiniaturized { window.deminiaturize(nil) }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps:true)
        if !ready { deferredPage = page }
        else if page != "open" { send(["event":"monitorPage", "page":page]) }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showWindow()
        return true
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard !awaitingQuit, sender.attachedSheet == nil else { return false }
        if protection.isMonitoring {
            sender.orderOut(nil)
        } else {
            NSApp.terminate(nil)
        }
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        if !care.removingSelf && !care.busy && worker == nil && scanQueue.isEmpty {
            appUpdates.afterQuit()
        }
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
