import AppKit
import Darwin

final class CareController {
    private static func bundleIdentity() -> [UInt64]? {
        let bundle = Bundle.main
        guard bundle.bundleIdentifier == "io.github.mreiffy.mac-file-scanner",
              bundle.bundleURL.pathExtension == "app", let binary = bundle.executableURL else { return nil }
        var directory = stat(), executable = stat()
        guard lstat(bundle.bundleURL.path, &directory) == 0, directory.st_mode & S_IFMT == S_IFDIR,
              lstat(binary.path, &executable) == 0, executable.st_mode & S_IFMT == S_IFREG else { return nil }
        return [UInt64(UInt32(bitPattern:directory.st_dev)), UInt64(directory.st_ino),
                UInt64(UInt32(bitPattern:executable.st_dev)), UInt64(executable.st_ino)]
    }

    private let launchedBundle = CareController.bundleIdentity()
    private let window: NSWindow
    private let send: ([String: Any]) -> Void
    static let checks: Set<String> = ["overview", "inventory", "combined", "updates", "performance"]
    private var jobs: [String: Process] = [:]
    private var confirming = false
    private var cancelledReview = false
    private var running: [String:NSRunningApplication] = [:]
    var busy: Bool { !jobs.isEmpty || confirming }
    var blocksScan: Bool { jobs["action"] != nil || confirming || jobs["combined"] != nil }
    init(window: NSWindow, send: @escaping ([String: Any]) -> Void) {
        self.window = window
        self.send = send
    }

    private func failure(_ message: String, op: String = "action") { send(["event":"careError", "op":op, "message":message]) }

    private func query(_ request: [String: Any], then: @escaping ([String: Any]) -> Void) {
        let operation = request["op"] as? String ?? ""
        let key = Self.checks.contains(operation) ? operation : "action"
        guard jobs[key] == nil else { return }
        let proc = Process()
        let input = Pipe(), output = Pipe()
        proc.executableURL = WorkerRuntime.python
        proc.arguments = ["-I", "-B", Bundle.main.resourceURL!.appendingPathComponent("care.py").path]
        proc.standardInput = input; proc.standardOutput = output
        do {
            var inputMessage = request
            inputMessage["streamProgress"] = true
            let data = try JSONSerialization.data(withJSONObject: inputMessage)
            try proc.run()
            jobs[key] = proc
            if key == "combined" || key == "inventory" { cancelledReview = false }
            input.fileHandleForWriting.write(data)
            input.fileHandleForWriting.closeFile()
        } catch { failure(error.localizedDescription, op:key); return }
        DispatchQueue.global(qos: .userInitiated).async {
            // Each line is one JSON frame. Search each incoming chunk once, even
            // when the final catalog spans many pipe reads.
            var partial = Data()
            var response: [String: Any]?
            let reader = output.fileHandleForReading
            while true {
                let chunk = reader.availableData
                if chunk.isEmpty { break }
                var start = chunk.startIndex
                for newline in chunk.indices where chunk[newline] == 10 {
                    partial.append(contentsOf: chunk[start..<newline])
                    if let frame = (try? JSONSerialization.jsonObject(with: partial)) as? [String: Any] {
                        if let message = frame["progress"] as? String {
                            DispatchQueue.main.async {
                                if self.jobs[key] === proc && !self.cancelledReview {
                                    self.send(["event":"careProgress", "op":key, "message":message])
                                }
                            }
                        } else { response = frame }
                    }
                    partial.removeAll(keepingCapacity: true)
                    start = chunk.index(after: newline)
                }
                partial.append(contentsOf: chunk[start...])
            }
            let final = response
            proc.waitUntilExit()
            DispatchQueue.main.async {
                self.jobs.removeValue(forKey:key)
                if (key == "combined" || key == "inventory") && self.cancelledReview {
                    self.failure("Review cancelled. Your files stayed in place.", op:key)
                    return
                }
                guard final?["ok"] as? Bool == true, let value = final?["value"] as? [String: Any] else {
                    self.failure(final?["message"] as? String ?? "The review ended before it completed.", op:key)
                    return
                }
                then(value)
            }
        }
    }

    private func displayPath(_ text: String) -> String {
        text.unicodeScalars.map { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator:
                return "\\u{" + String(scalar.value, radix:16, uppercase:true) + "}"
            default:
                return scalar == "\\" ? "\\\\" : String(scalar)
            }
        }.joined()
    }

    private func confirm(title: String, body: String, button: String, paths: [String] = [], approved: @escaping () -> Void) {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = title
        alert.informativeText = body
        if !paths.isEmpty {
            let list = NSScrollView(frame:NSRect(x:0,y:0,width:420,height:150))
            let text = NSTextView(frame:list.bounds)
            text.isEditable = false
            text.isVerticallyResizable = true
            text.string = paths.map(displayPath).joined(separator:"\n")
            text.font = .systemFont(ofSize:12)
            list.hasVerticalScroller = true
            list.documentView = text
            alert.accessoryView = list
        }
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: button)
        confirming = true
        send(["event":"careProgress", "message":"Waiting for your confirmation."])
        alert.beginSheetModal(for: window) { choice in
            self.confirming = false
            if choice == .alertSecondButtonReturn {
                self.send(["event":"careProgress", "message":"Completing the approved action…"])
                approved()
            }
            else { self.send(["event":"careIdle"]) }
        }
    }

    func handle(_ body: [String: Any], scanning: Bool, reviewCompleted: @escaping () -> Void) {
        guard let op = body["op"] as? String else { return }
        if op == "cancelReview" {
            if let process = jobs["inventory"] ?? jobs["combined"], process.isRunning { cancelledReview = true; process.terminate() }
            return
        }
        let reviewing = jobs["inventory"] != nil || jobs["combined"] != nil
        let fileAction = op == "act" || op == "batch"
        if jobs[op] != nil { return }
        if confirming || jobs["action"] != nil ||
            ((op == "inventory" || op == "combined") && reviewing) ||
            (op == "combined" && scanning) || (fileAction && (reviewing || scanning)) ||
            (op == "uninstallSelf" && (busy || scanning)) ||
            (body["operation"] as? String == "upgrade" && jobs["updates"] != nil) {
            failure("Wait for the operation using these files to finish.", op:Self.checks.contains(op) ? op : "action")
            return
        }
        switch op {
        case "overview", "inventory", "performance", "updates", "combined":
            query(["op":op, "separateUpdates":op == "combined"]) { result in
                var value = result
                if op == "performance" {
                    self.running = [:]
                    var apps: [[String:String]] = []
                    for app in NSWorkspace.shared.runningApplications where app.activationPolicy == .regular && app != NSRunningApplication.current && app.bundleIdentifier != "com.apple.finder" {
                        let id = UUID().uuidString
                        self.running[id] = app
                        apps.append(["id":id,"name":app.localizedName ?? "Application"])
                    }
                    value["running"] = apps
                }
                self.send(["event":"careData", "op":op, "value":value])
                if op == "combined" { reviewCompleted() }
            }
        case "locate":
            guard let ref = body["ref"] as? [String: Any] else { return }
            query(["op":"locate","ref":ref]) { value in
                if let paths = value["paths"] as? [String] { NSWorkspace.shared.activateFileViewerSelecting(paths.map { URL(fileURLWithPath:$0) }) }
                self.send(["event":"careIdle"])
            }
        case "act":
            let labels = ["trash":"Move to Trash","uninstall":"Uninstall app","quarantine":"Quarantine file",
                          "restore":"Restore file","erase":"Delete permanently","upgrade":"Update app","evict":"Remove local download"]
            guard let ref = body["ref"] as? [String: Any], let action = body["operation"] as? String,
                  let label = labels[action] else { return }
            self.query(["op":"plan","ref":ref,"action":action]) { plan in
                guard let target = plan["target"] as? String, let note = plan["note"] as? String else { return }
                self.confirm(title:label + "?", body:self.displayPath(note) + "\n\n" + self.displayPath(target), button:label) {
                    self.query(["op":"apply","ref":ref,"action":action,"target":target,"expected":plan["expected"] ?? []]) { value in
                        self.send(["event":"careApplied","ref":ref,"operation":action,"value":value])
                    }
                }
            }
        case "batch":
            guard let refs = body["refs"] as? [[String:Any]], !refs.isEmpty, refs.count <= 120 else { failure("Choose up to 120 items."); return }
            query(["op":"planBatch","refs":refs]) { plan in
                guard let items = plan["items"] as? [[String:Any]] else { return }
                let paths = items.compactMap { $0["target"] as? String }
                let bytes = items.reduce(Int64(0)) { $0 + (($1["bytes"] as? NSNumber)?.int64Value ?? 0) }
                let size = ByteCountFormatter.string(fromByteCount:bytes,countStyle:.file)
                self.confirm(title:"Move " + String(items.count) + " files to Trash?",body:"Review the selected paths (" + size + "). Each file will be checked again. You can recover moved files from Trash.",button:"Move to Trash",paths:paths) {
                    self.query(["op":"applyBatch","items":items]) { value in self.send(["event":"careBatch","value":value]) }
                }
            }
        case "quitApp":
            guard let id=body["id"] as? String, let app=running[id], !app.isTerminated else { failure("Refresh activity to see current apps."); return }
            confirm(title:"Quit " + (app.localizedName ?? "app") + "?", body:"The app will receive a normal quit request and can ask you to save your work.", button:"Request quit") {
                if app.terminate() { self.send(["event":"careIdle","message":"Quit requested. Refresh activity to check the result."]) }
                else { self.failure("The app declined the quit request.") }
            }
        case "open":
            let destinations = ["activity":"file:///System/Applications/Utilities/Activity%20Monitor.app",
                "login":"x-apple.systempreferences:com.apple.LoginItems-Settings.extension",
                "system":"x-apple.systempreferences:com.apple.Software-Update-Settings.extension",
                "privacy":"x-apple.systempreferences:com.apple.preference.security?Privacy",
                "store":"macappstore://showUpdatesPage"]
            if let key = body["destination"] as? String, let dst = destinations[key], let url = URL(string:dst) {
                if !NSWorkspace.shared.open(url) { failure("macOS could not open that destination.") }
                else { send(["event":"careIdle"]) }
            }
        case "uninstallSelf":
            let app = Bundle.main.bundleURL
            guard let identity = launchedBundle, identity == Self.bundleIdentity() else {
                failure("The installed scanner changed. Reopen the current copy before uninstalling."); return
            }
            confirm(title:"Uninstall Mac Scanner?", body:"The app will move to Trash and quit. Your quarantine, reports, definitions, and Homebrew installation will stay in place.\n\n" + displayPath(app.path), button:"Move app to Trash") {
                var coordination: NSError?
                var moved = false
                NSFileCoordinator().coordinate(writingItemAt:app, options:.forDeleting, error:&coordination) { url in
                    guard url.standardizedFileURL == app.standardizedFileURL, identity == Self.bundleIdentity() else {
                        self.failure("The scanner was moved or replaced. Uninstall was cancelled."); return
                    }
                    do {
                        let service = DailyScan.service
                        if service.status == .enabled || service.status == .requiresApproval { try service.unregister() }
                        try FileManager.default.trashItem(at:url,resultingItemURL:nil)
                        moved = true
                    }
                    catch { self.failure(error.localizedDescription) }
                }
                if let err = coordination { self.failure(err.localizedDescription) }
                if moved { NSApp.terminate(nil) }
            }
        default: break
        }
    }
}
