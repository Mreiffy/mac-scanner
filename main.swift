import Cocoa
import WebKit

final class ScannerApp: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKScriptMessageHandler {
    private var window: NSWindow!
    private var web: WKWebView!
    private lazy var care = CareController(window: window, send: { [weak self] event in self?.send(event) })
    private var worker: Process?
    private var selected: [URL] = []
    private var ready = false
    private var awaitingQuit = false
    private var cancelRequested = false
    private var readingHealth = false
    private var refreshHealthAgain = false
    private let assets = Bundle.main.resourceURL!
    private let history = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("Mac File Scanner/history")
    private var index: URL { assets.appendingPathComponent("ui/index.html") }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let appMenu = NSMenu()
        let appItem = NSMenuItem()
        appMenu.addItem(appItem)
        let menu = NSMenu()
        let updates = menu.addItem(withTitle: "Check for Mac Scanner Updates…", action: #selector(checkAppUpdate(_:)), keyEquivalent: "")
        updates.target = self
        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit Mac Scanner", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = menu
        let editItem = NSMenuItem()
        appMenu.addItem(editItem)
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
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
        _ = care  // Capture the launched bundle before presenting any removal actions.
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
        if ready && (worker != nil || care.busy || window.attachedSheet != nil) {
            send(["event":"careNotice","message":"Finish the current operation, then select the Finder items again."])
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

    private func sendHistory() {
        let keys: Set<URLResourceKey> = [.contentModificationDateKey]
        let files = (try? FileManager.default.contentsOfDirectory(at: history, includingPropertiesForKeys: Array(keys))) ?? []
        let dated = files.filter { $0.pathExtension == "json" }.map { url in
            (url, (try? url.resourceValues(forKeys: keys).contentModificationDate) ?? Date.distantPast)
        }
        let rows = dated.sorted { $0.1 > $1.1 }.prefix(30).compactMap { pair -> [String: Any]? in
            guard let r = report(pair.0.deletingPathExtension().lastPathComponent) else { return nil }
            return r.filter { ["id", "scope", "state", "checked", "detections", "skipped", "finished"].contains($0.key) }
        }
        send(["event": "history", "items": rows])
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame, message.webView === web,
              message.frameInfo.request.url?.standardizedFileURL == index.standardizedFileURL,
              let body = message.body as? [String: Any], let action = body["action"] as? String else { return }
        switch action {
        case "ready":
            ready = true
            sendHistory()
            sendDefinitionHealth()
            send(DailyScan.status())
            if !selected.isEmpty { send(["event":"selection", "items":selected.map { $0.path }]) }
        case "scheduleStatus": send(DailyScan.status())
        case "schedule":
            guard let enabled = body["enabled"] as? Bool else { return }
            do {
                if enabled { try DailyScan.service.register() } else { try DailyScan.service.unregister() }
            } catch { self.error(error.localizedDescription) }
            send(DailyScan.status())
        case "retryReport":
            guard worker == nil, !care.busy, let id = body["id"] as? String, let saved = report(id),
                  saved["definition_failure"] is [String:Any], let scope = saved["scope"] as? String,
                  ["quick","full","home","custom"].contains(scope), let roots = saved["roots"] as? [String],
                  scope != "custom" || (!roots.isEmpty && roots.allSatisfy({ $0.hasPrefix("/") })) else {
                error("The scan could not restart. Select the items again."); return
            }
            start(scope:scope, paths:roots.map { URL(fileURLWithPath:$0) })
        case "definitionHealth": sendDefinitionHealth()
        case "care":
            guard worker == nil else { send(["event":"careError","message":"Wait for the scan to finish."]); return }
            care.handle(body) { self.start(scope:"quick") }
        case "choose":
            guard worker == nil else { return }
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
            guard worker == nil else { return }
            guard !care.busy else { error("Wait for the current Mac care operation to finish."); return }
            guard let scope = body["scope"] as? String, ["quick", "full", "home", "custom"].contains(scope) else {
                error("Choose a scan mode and try again.")
                return
            }
            guard scope != "custom" || !selected.isEmpty else { error("Choose at least one item."); return }
            start(scope: scope)
        case "cancel":
            cancelRequested = true
            if worker?.isRunning == true { worker?.terminate() }
        case "report":
            if let id = body["id"] as? String, let r = report(id) { send(["event": "result", "report": r]) }
            else { error("This report is no longer available.") }
        case "selectIssue", "selectFinding":
            guard worker == nil, !care.busy, let id = body["id"] as? String, let i = body["index"] as? Int,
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

    private func start(scope: String, paths: [URL]? = nil) {
        let task = Process()
        task.executableURL = WorkerRuntime.python
        #if SCANNER_UI_TEST
        let script = "window_worker.py"
        #else
        let script = "scanner.py"
        #endif
        task.arguments = ["-I", "-B", assets.appendingPathComponent(script).path, "--json", scope] +
            (scope == "custom" ? ["--"] + (paths ?? selected).map { $0.path } : [])
        let out = Pipe()
        task.standardOutput = out
        task.standardError = FileHandle.standardError
        do { try task.run() }
        catch { self.error("Could not start the scan worker. Reinstall the app or check the runtime used by your source build."); return }
        worker = task
        cancelRequested = false
        DispatchQueue.global(qos: .userInitiated).async {
            var buffer = Data()
            var finalEvent: [String: Any]?
            let reader = out.fileHandleForReading
            while true {
                let chunk = reader.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                while let newline = buffer.firstIndex(of: 10) {
                    let line = Data(buffer[..<newline])
                    buffer.removeSubrange(...newline)
                    guard let event = try? JSONSerialization.jsonObject(with: line) as? [String: Any] else { continue }
                    if event["event"] as? String == "result" { finalEvent = event }
                    else { DispatchQueue.main.async { self.send(event) } }
                }
            }
            task.waitUntilExit()
            let result = finalEvent
            DispatchQueue.main.async {
                self.worker = nil
                if let event = result { self.send(event) }
                else {
                    self.error(self.cancelRequested ? "Scan cancelled." : "The scanner stopped before it could save a report.")
                }
                self.sendHistory()
                self.sendDefinitionHealth()
                if self.awaitingQuit { NSApp.reply(toApplicationShouldTerminate: true) }
            }
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        NSApp.terminate(nil)
        return false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if care.busy {
            send(["event":"careNotice", "message":"Wait for the current operation to finish before quitting."])
            return .terminateCancel
        }
        guard let task = worker, task.isRunning else { return .terminateNow }
        if awaitingQuit { return .terminateLater }
        let alert = NSAlert()
        alert.messageText = "Cancel this scan and quit?"
        alert.informativeText = "Your files will stay in place."
        alert.addButton(withTitle: "Keep scanning")
        alert.addButton(withTitle: "Cancel scan and quit")
        guard alert.runModal() == .alertSecondButtonReturn else { return .terminateCancel }
        awaitingQuit = true
        cancelRequested = true
        task.terminate()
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
