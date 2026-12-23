import AppKit
import Darwin

// Session-only results. A later clean download must not hide a warning for a
// different file. File paths never leave native code for WebKit or history.
struct IncomingSkills {
    private var waiting = [String]()
    private var rows = [[String:Any]]()
    private var checked = 0
    private var limited = false
    private var overflow = false
    private var lastCheck: String?
    private(set) var files = [String:URL]()
    private(set) var newWarning = false

    mutating func enqueue(_ paths: [String]) {
        var queued = Set(waiting)
        for path in paths where queued.insert(path).inserted {
            guard waiting.count < 256 else { overflow = true; break }
            waiting.append(path)
        }
    }

    mutating func take() -> [String]? {
        guard !waiting.isEmpty else { return nil }
        // At most 16 x 2 MiB in one review. Let other tasks run between batches.
        let next = Array(waiting.prefix(16))
        waiting.removeFirst(next.count)
        return next
    }

    mutating func clearQueue() { waiting.removeAll(); overflow = false }
    mutating func failed() { limited = true }

    mutating func accept(_ report: [String:Any], for paths: [String]) -> [String:Any] {
        let batch = Set(paths)
        let before = limited
        if overflow { limited = true; overflow = false }
        if report["limited"] as? Bool == true { limited = true }
        else {
            files = files.filter { !batch.contains($0.value.path) }
            let remaining = files
            rows.removeAll { remaining[$0["id"] as? String ?? ""] == nil }
        }
        let count = report["checked"] as? Int ?? 0
        checked += count
        var added = [[String:Any]]()
        for var row in report["rows"] as? [[String:Any]] ?? [] {
            guard let path = row.removeValue(forKey:"path") as? String, batch.contains(path)
                else { limited = true; continue }
            let id = UUID().uuidString
            files[id] = URL(fileURLWithPath:path)
            row["id"] = id
            added.append(row)
        }
        if count > 0 || !added.isEmpty {
            lastCheck = report["finished"] as? String
            if (report["indicators"] as? [String:Any])?["status"] as? String != "current" { limited = true }
        }
        rows.insert(contentsOf:added, at:0)
        while rows.count > 64 {
            if let id = rows.removeLast()["id"] as? String { files[id] = nil }
            limited = true
        }
        newWarning = !added.isEmpty || (limited && !before)
        return ["rows":rows, "checked":checked, "limited":limited, "finished":lastCheck ?? "",
                "flagged":rows.filter { $0["flagged"] as? Bool == true }.count,
                "skipped":rows.filter { $0["partial"] as? Bool == true }.count]
    }
}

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
    private static let localChecks: Set<String> = ["aiAudit", "aiSelection", "beforeOpening", "startupAudit"]
    private static let feeds: Set<String> = ["definitionRefresh", "ruleRefresh", "indicatorRefresh"]
    // Finder counts space macOS can free when needed, such as local snapshots.
    static func diskSpace() -> [String:Int64]? {
        let keys: Set<URLResourceKey> = [.volumeTotalCapacityKey,.volumeAvailableCapacityKey,.volumeAvailableCapacityForImportantUsageKey]
        guard let values = try? URL(fileURLWithPath:NSHomeDirectory()).resourceValues(forKeys:keys),
              let total = values.volumeTotalCapacity, let free = values.volumeAvailableCapacity else { return nil }
        return ["total":Int64(total),"free":Int64(free),
                "available":max(Int64(free),values.volumeAvailableCapacityForImportantUsage ?? 0)]
    }
    static let checks: Set<String> = Set(["overview", "inventory", "storage", "combined", "updates", "performance", "integrations", "secureDownload", "aiDownloads"]).union(localChecks).union(feeds)
    private var incoming = IncomingSkills()
    private struct DownloadOffer {
        let id = UUID().uuidString
        let name: String
        let source: String
        let writer: FileHandle
    }
    private var downloadOffer: DownloadOffer?
    private var publishingDownload = false
    private var closing = false
    private var reviewFiles = [String:[String:URL]]()
    private var protectionTimer: Timer?
    private var nextReview = Date.distantPast
    private var snapshots = [String:ReviewSnapshot]()
    private var inspecting = Set<String>()
    private var recheck = Set<String>()
    private let inspectionQueue = DispatchQueue(label:"MacScanner.reviewChanges", qos:.utility)
    private var nextRefresh = [String:Date]()
    private var automatic = Set<String>()
    private let monitors = ["aiAudit", "startupAudit"]
    private var baselineTokens = [String:String]()
    private var aiSession: [String:Any]?
    // Paths, revalidation tokens and comparison fingerprints never enter WebKit.
    private var aiTargets = [String:(token:String, kind:String?)]()
    private var lastSignals = [String:Set<String>]()
    private var jobs: [String: Process] = [:]
    private var pending: Set<String> = []
    var didFinish: (() -> Void)?
    var watchAlert: ((ProtectionNotice) -> Void)?
    private var skillChecks: Set<String> = []
    private var cancelledJobs: Set<String> = []
    private var running: [String:NSRunningApplication] = [:]
    var busy: Bool { !pending.isEmpty }
    // These are automatic refreshes. They can stop without a decision from the user.
    private let refreshes = CareController.feeds.union(["integrations"])
    var hasUserTasks: Bool { !pending.isSubset(of:refreshes.union(automatic)) }

    func startProtection() {
        protectionTimer?.invalidate()
        for op in monitors {
            let enabled = UserDefaults.standard.bool(forKey:"watch-" + op)
            send(["event":"careProtection", "op":op, "enabled":enabled])
        }
        pollProtection()
    }

    private func watching(_ key: String) -> Bool {
        UserDefaults.standard.bool(forKey:"watch-" + key)
    }

    var hasEnabledWatches: Bool { monitors.contains(where:watching) }

    private var watchesSkillsInDownloads: Bool {
        !closing && !removingSelf && watching("aiAudit") && UserDefaults.standard.bool(forKey:"watchDownloads")
    }

    func checkIncomingSkills(_ snapshot: DownloadSnapshot) {
        guard watchesSkillsInDownloads else { return }
        incoming.enqueue(snapshot.instructionFiles)
        nextIncomingBatch()
    }

    func stopIncomingSkills() {
        incoming.clearQueue()
        if let proc = jobs["aiDownloads"] {
            cancelledJobs.insert("aiDownloads")
            if proc.isRunning { proc.terminate() }
        }
    }

    private func nextIncomingBatch() {
        let key = "aiDownloads"
        guard watchesSkillsInDownloads, !pending.contains(key), let batch = incoming.take() else { return }
        automatic.insert(key)
        pending.insert(key)
        emit(["event":"careProgress","message":"Checking new downloads for AI instructions…"], for:key)
        query(["op":key, "paths":batch], key:key) { result in
            guard self.watchesSkillsInDownloads else { self.emit(["event":"careIdle"], for:key); return }
            let value = self.incoming.accept(result, for:batch)
            self.reviewFiles[key] = self.incoming.files
            self.emit(["event":"careData", "value":value], for:key)
            if self.incoming.newWarning && (!NSApp.isActive || !self.window.isVisible) { self.watchAlert?(.ai) }
        }
    }

    // One deadline for all watches and feeds. With the watches disabled there
    // is no minute timer. An in-flight refresh schedules its next check on exit.
    private func scheduleProtection() {
        protectionTimer?.invalidate()
        protectionTimer = nil
        guard !closing else { return }
        var dates = Self.feeds.compactMap { pending.contains($0) ? nil : nextRefresh[$0] }
        if hasEnabledWatches { dates.append(nextReview) }
        guard let first = dates.min() else { return }
        let delay = max(1,first.timeIntervalSinceNow)
        protectionTimer = Timer.scheduledTimer(withTimeInterval:delay, repeats:false) { [weak self] _ in
            self?.pollProtection(force:false)
        }
        protectionTimer?.tolerance = min(30,delay * 0.05)
    }

    // Startup and wake always re-read content. Idle checks reuse only metadata
    // from the preceding review. Uncertain results fall back to a full check.
    func pollProtection(force: Bool = true) {
        guard !closing else { return }
        let now = Date()
        if force || nextReview <= now || nextReview.timeIntervalSince(now) > 60 {
            nextReview = now.addingTimeInterval(60)
            for key in monitors where watching(key) {
                if pending.contains(key) {
                    if force { recheck.insert(key) }
                    continue
                }
                guard !force, let snapshot = snapshots[key] else { runMonitor(key); continue }
                guard inspecting.insert(key).inserted else { continue }
                inspectionQueue.async { [weak self] in
                    let changed = !snapshot.unchanged()
                    DispatchQueue.main.async { [weak self] in
                        guard let self = self else { return }
                        self.inspecting.remove(key)
                        guard changed, self.snapshots[key] === snapshot, self.watching(key) else { return }
                        self.runMonitor(key)
                    }
                }
            }
        }
        for op in Self.feeds {
            // The worker rechecks on-disk cooldowns, including after a clock change.
            let due = nextRefresh[op] ?? .distantPast
            if Date() >= due || due.timeIntervalSinceNow > 86400 { runMonitor(op) }
        }
        scheduleProtection()
    }

    private func runMonitor(_ op: String) {
        guard !pending.contains(op), !removingSelf, !closing else { return }
        automatic.insert(op)
        handle(["op":op], scanning:false) {}
    }

    #if SCANNER_UI_TEST
    var testCheckingDownloads: Bool { pending.contains("aiDownloads") }

    func testMinute(_ after: (() -> Void)? = nil) {
        let original = snapshots["aiAudit"]
        precondition(original != nil)
        nextReview = .distantPast
        pollProtection(force:false)
        guard let after = after else { return }
        // Serial barriers observe the actual native decision, without waiting a minute.
        inspectionQueue.async { [weak self] in
            DispatchQueue.main.async {
                precondition(self?.snapshots["aiAudit"] === original && self?.pending.contains("aiAudit") == false)
                print("Unchanged minute skipped the AI worker")
                after()
            }
        }
    }
    #endif

    func stopRefreshes() {
        protectionTimer?.invalidate()
        closing = true
        snapshots.removeAll()
        recheck.removeAll()
        try? downloadOffer?.writer.close()
        downloadOffer = nil
        for key in refreshes.union(automatic) {
            if let process = jobs[key], process.isRunning { process.terminate() }
        }
    }

    private var removalID: String?
    var removingSelf: Bool { removalID != nil }
    init(window: NSWindow, send: @escaping ([String: Any]) -> Void) {
        self.window = window
        self.send = send
    }

    private func emit(_ event: [String: Any], for key: String) {
        var tagged = event
        if Self.checks.contains(key) { tagged["op"] = key }
        else { tagged["requestID"] = key }
        let finished = event["event"] as? String != "careProgress"
        if finished {
            if Self.feeds.contains(key) {
                let data = event["value"] as? [String:Any]
                let interval = data?["delay"] as? Int ?? (data == nil ? 900 : 21600)
                nextRefresh[key] = Date().addingTimeInterval(TimeInterval(max(60, min(86400, interval))))
            }
            pending.remove(key)
            if key == "secureDownload" {
                downloadOffer = nil
                publishingDownload = false
            }
            automatic.remove(key)
            skillChecks.remove(key)
            if removalID == key { removalID = nil }
        }
        send(tagged)
        if finished {
            if key == "aiDownloads" { nextIncomingBatch() }
            if Self.feeds.contains(key) { scheduleProtection() }
            if recheck.remove(key) != nil && watching(key) { runMonitor(key) }
            didFinish?()
        }
    }

    private func failure(_ message: String, for key: String) {
        if key == "aiDownloads" {
            incoming.failed()
            if watchesSkillsInDownloads && (!NSApp.isActive || !window.isVisible) { watchAlert?(.ai) }
            emit(["event":"careError", "message":"A download couldn’t be checked for AI instructions. Keep it closed and choose it in AI security."], for:key)
            return
        }
        emit(["event":"careError", "message":message], for:key)
    }

    private func query(_ request: [String: Any], key: String, then: @escaping ([String: Any]) -> Void) {
        let proc = Process()
        let input = Pipe(), output = Pipe()
        proc.executableURL = WorkerRuntime.python
        let background = automatic.contains(key)
        if background { proc.qualityOfService = .utility }
        proc.arguments = ["-I", "-B", Bundle.main.resourceURL!.appendingPathComponent("care.py").path]
        let interactive = key == "secureDownload"
        if interactive { proc.arguments?.append("--download") }
        proc.standardInput = input; proc.standardOutput = output
        let data: Data
        let writer = input.fileHandleForWriting
        _ = fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1)
        do {
            var inputMessage = request
            inputMessage["streamProgress"] = true
            data = try JSONSerialization.data(withJSONObject: inputMessage)
            try proc.run()
            jobs[key] = proc
        } catch { failure(error.localizedDescription, for:key); return }
        DispatchQueue.global(qos: background ? .utility : .userInitiated).async {
            // A large confirmed batch may exceed the capacity of an OS pipe.
            do {
                try writer.write(contentsOf:data)
                if interactive { try writer.write(contentsOf: Data([10])) }
            }
            catch { if proc.isRunning { proc.terminate() } }
            if !interactive { try? writer.close() }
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
                                if self.jobs[key] === proc && !self.cancelledJobs.contains(key) {
                                    self.emit(["event":"careProgress", "message":message], for:key)
                                }
                            }
                        } else if interactive, let offer = frame["offer"] as? [String:Any] {
                            DispatchQueue.main.async {
                                guard self.jobs[key] === proc, !self.closing, !self.cancelledJobs.contains(key),
                                      let name = offer["name"] as? String, let source = offer["source"] as? String,
                                      self.downloadOffer == nil else { try? writer.close(); return }
                                let decision = DownloadOffer(name:name,source:source,writer:writer)
                                self.downloadOffer = decision
                                self.emit(["event":"careProgress","offer":offer,"ticket":decision.id], for:key)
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
                if interactive { try? writer.close() }
                if self.cancelledJobs.remove(key) != nil {
                    if interactive || key == "aiDownloads" {
                        self.emit(["event":"careIdle"],for:key)
                    } else if self.skillChecks.contains(key) {
                        self.emit(["event":"careIdle", "message":"Skill check cancelled."], for:key)
                    } else {
                        self.failure("Review cancelled. Your files stayed in place.", for:key)
                    }
                    return
                }
                guard final?["ok"] as? Bool == true, let value = final?["value"] as? [String: Any] else {
                    self.failure(final?["message"] as? String ?? "The review ended before it completed.", for:key)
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

    private func confirm(key: String, title: String, body: String, button: String, paths: [String] = [], approved: @escaping () -> Void) {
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
        emit(["event":"careProgress", "message":"Waiting for your confirmation."], for:key)
        alert.beginSheetModal(for: window) { choice in
            if choice == .alertSecondButtonReturn {
                self.emit(["event":"careProgress", "message":"Completing the approved action…"], for:key)
                approved()
            }
            else { self.emit(["event":"careIdle"], for:key) }
        }
    }

    func handle(_ body: [String: Any], scanning: Bool, reviewCompleted: @escaping () -> Void) {
        guard let op = body["op"] as? String else { return }
        // The page cannot supply paths to the automatic read-only worker.
        if op == "aiDownloads" { return }
        if op == "clearIncoming" {
            guard !pending.contains("aiDownloads") else { return }
            incoming = IncomingSkills()
            reviewFiles["aiDownloads"] = nil
            send(["op":"aiDownloads","event":"careIdle","cleared":true])
            return
        }
        if op == "discardDownload" {
            guard !publishingDownload, let proc = jobs["secureDownload"], proc.isRunning,
                  cancelledJobs.insert("secureDownload").inserted else { return }
            proc.terminate()
            return
        }
        if op == "saveDownload" {
            guard let offer = downloadOffer, body["ticket"] as? String == offer.id,
                  !cancelledJobs.contains("secureDownload"), !publishingDownload,
                  window.attachedSheet == nil else { return }
            let sheet = NSAlert()
            sheet.messageText = "Save this file to Downloads?"
            sheet.informativeText = displayPath(offer.name) + "\nFrom " + displayPath(offer.source) +
                "\n\nNo known threats matched. Check that you trust the source. Mac Scanner won’t open this file."
            sheet.addButton(withTitle:"Discard")
            sheet.addButton(withTitle:"Save to Downloads")
            publishingDownload = true
            sheet.beginSheetModal(for:window) { answer in
                guard self.downloadOffer?.id == offer.id else { return }
                self.downloadOffer = nil
                if answer == .alertSecondButtonReturn {
                    self.emit(["event":"careProgress","message":"Verifying the copy and saving…","saving":true],for:"secureDownload")
                    try? offer.writer.write(contentsOf:Data("save\n".utf8))
                }
                try? offer.writer.close()
            }
            return
        }
        if op == "refreshProtection" {
            for feed in Self.feeds where !pending.contains(feed) {
                handle(["op":feed, "force":true], scanning:scanning) {}
            }
            return
        }
        if op == "watchProtection" {
            guard let key = body["review"] as? String, monitors.contains(key),
                  let enabled = body["enabled"] as? Bool else { return }
            UserDefaults.standard.set(enabled, forKey:"watch-" + key)
            if key == "aiAudit" && !enabled { stopIncomingSkills() }
            snapshots[key] = nil
            recheck.remove(key)
            send(["event":"careProtection", "op":key, "enabled":enabled])
            if enabled {
                if nextReview <= Date() { nextReview = Date().addingTimeInterval(60) }
                if pending.contains(key) { recheck.insert(key) }
                else { runMonitor(key) }
            }
            else if automatic.contains(key), let job = jobs[key], job.isRunning {
                cancelledJobs.insert(key)
                job.terminate()
            }
            scheduleProtection()
            return
        }
        if op == "revealReview" {
            guard let key = body["review"] as? String, let id = body["id"] as? String,
                  let file = reviewFiles[key]?[id], FileManager.default.fileExists(atPath:file.path) else {
                send(["event":"careNotice","message":"That result has changed. Check again to locate it."])
                return
            }
            NSWorkspace.shared.activateFileViewerSelecting([file])
            return
        }
        if op == "cancelReview" || op == "cancelSkill" {
            if let review = body["review"] as? String,
               (op == "cancelReview" ? ["inventory", "storage", "combined"].contains(review) || Self.localChecks.contains(review) : skillChecks.contains(review)),
               let process = jobs[review], process.isRunning, cancelledJobs.insert(review).inserted {
                process.terminate()
            }
            return
        }
        let key: String
        if op == "clearAIHistory" { key = "aiAudit" }
        else if Self.checks.contains(op) { key = op }
        else if let id = body["requestID"] as? String, UUID(uuidString:id) != nil { key = id }
        else { return }
        guard !pending.contains(key) else { return }
        if removingSelf || (op == "uninstallSelf" && (busy || scanning)) {
            failure("Finish running tasks before uninstalling Mac Scanner.", for:key)
            return
        }
        pending.insert(key)
        snapshots[key] = nil
        if op == "uninstallSelf" { removalID = key }
        func fail(_ message: String) { self.failure(message, for:key) }
        func reply(_ event: [String:Any]) { self.emit(event, for:key) }
        switch op {
        case "clearAIHistory":
            guard window.attachedSheet == nil else { fail("Close the current dialog first."); return }
            confirm(key:key, title:"Clear AI change history?",
                    body:"This removes the local summaries. Saved comparisons, current warnings and quarantine stay in place. An active watch will record future checks.",
                    button:"Clear history") {
                self.query(["op":op], key:key) { _ in reply(["event":"careIdle","historyCleared":true]) }
            }
        case "aiAudit", "aiSelection", "beforeOpening", "startupAudit":
            let saving = monitors.contains(op) && body["saveReference"] as? Bool == true
            func review(_ paths: [String]) {
                var request: [String:Any] = ["op":op,"paths":paths]
                if self.monitors.contains(op) { request["capture"] = self.watching(op) }
                if op == "aiAudit" {
                    request["session"] = self.aiSession
                    request["watching"] = UserDefaults.standard.bool(forKey:"watch-aiAudit")
                }
                if saving {
                    guard let token = self.baselineTokens[key] else { fail("Complete another check first."); return }
                    request["baseline"] = token
                }
                self.emit(["event":"careProgress","message":"Reading local files…"], for:key)
                self.query(request, key:key) { result in
                    var value = result
                    // The watch list includes unflagged paths. Never send it to WebKit.
                    let watch = value.removeValue(forKey:"_watch")
                    if !self.closing, self.monitors.contains(key), self.watching(key) {
                        self.snapshots[key] = ReviewSnapshot(watch)
                    }
                    if self.monitors.contains(key) {
                        self.baselineTokens[key] = value.removeValue(forKey:"baselineToken") as? String
                        value["canSave"] = self.baselineTokens[key] != nil
                    }
                    if let reference = value.removeValue(forKey:"sessionReference") as? [String:Any] {
                        self.aiSession = reference
                    } else if op == "aiAudit", value["savedReference"] as? Bool == true {
                        self.aiSession = nil
                    }
                    var targets = [String:(token:String, kind:String?)]()
                    var files = [String:URL]()
                    var previous = [String:String]()
                    for (id, file) in self.reviewFiles[key] ?? [:] { previous[file.path] = id }
                    var signals = Set<String>()
                    value["rows"] = (result["rows"] as? [[String:Any]] ?? []).map { row -> [String:Any] in
                        var entry = row
                        if let path = entry.removeValue(forKey:"path") as? String {
                            let token = entry.removeValue(forKey:"reviewToken") as? String
                            var id = previous[path] ?? UUID().uuidString
                            if op == "aiAudit", let token = token {
                                if self.aiTargets[id]?.token != token { id = UUID().uuidString }
                                targets[id] = (token, entry["quarantineKind"] as? String)
                            }
                            files[id] = URL(fileURLWithPath:path)
                            entry["id"] = id
                            // A helper can carry a code warning even when it is
                            // outside text review. Only silent exclusions are routine.
                            if row["supporting"] as? Bool != true || row["flagged"] as? Bool == true {
                                for reason in row["reasons"] as? [String] ?? [] where reason != "reference-only" {
                                    signals.insert(id + "/" + reason)
                                }
                            }
                        }
                        return entry
                    }
                    if op == "aiAudit" { self.aiTargets = targets }
                    if self.monitors.contains(op) {
                        if let removed = value["removed"] as? Int, removed > 0 {
                            signals.insert("removed/" + String(removed))
                        }
                        if value["limited"] as? Bool == true || value["referenceInvalid"] as? Bool == true {
                            signals.insert("incomplete")
                        }
                        // A repeated inventory after relaunch still shows its
                        // full report. Only a new watch signal needs a Dock bounce.
                        let repeated = value["unchangedReview"] as? Bool == true && self.lastSignals[key] == nil
                        if !repeated, self.automatic.contains(op), self.watching(op), !NSApp.isActive || !self.window.isVisible,
                           !signals.isSubset(of:self.lastSignals[key] ?? []) {
                            self.watchAlert?(op == "aiAudit" ? .ai : .startup)
                        }
                        self.lastSignals[key] = signals
                    }
                    self.reviewFiles[key] = files
                    reply(["event":"careData","value":value])
                }
            }
            if saving {
                guard window.attachedSheet == nil else { fail("Close the current dialog first."); return }
                let content = op == "aiAudit" ? "AI files, connection fingerprints and permission categories" : "startup files and extension manifests"
                confirm(key:key, title:"Save this list for comparison?",
                        body:"Replace the saved comparison for these " + content + ". Only fingerprints, review categories and the date stay on your Mac. Existing warnings remain visible.",
                        button:"Save comparison") { review([]) }
                return
            }
            if op != "aiSelection" && op != "beforeOpening" { review([]); return }
            guard window.attachedSheet == nil else { fail("Close the current dialog first."); return }
            let panel = NSOpenPanel()
            panel.canChooseDirectories = op != "beforeOpening"
            panel.allowsMultipleSelection = op != "beforeOpening"
            panel.resolvesAliases = false
            panel.prompt = op == "beforeOpening" ? "Scan file" : "Check permissions"
            panel.message = op == "beforeOpening" ? "Choose one file. It will stay closed during and after this check." :
                "Select AI skills, Markdown, MCP configuration files or a project folder for local review."
            panel.beginSheetModal(for:window) { response in
                if response == .OK { review(panel.urls.map(\.path)) }
                else { reply(["event":"careIdle"]) }
            }
        case "aiName", "aiQuarantine":
            guard let id = body["id"] as? String, let file = reviewFiles["aiAudit"]?[id],
                  let target = aiTargets[id] else { fail("The review changed. Check installed tools again."); return }
            guard window.attachedSheet == nil else { fail("Close the current dialog first."); return }
            var request: [String:Any] = ["op":op, "path":file.path, "token":target.token]
            if op == "aiName" {
                guard let number = body["number"] as? Int, number > 0 else { fail("Select a connection."); return }
                request["number"] = number
                query(request, key:key) { response in
                    guard self.window.attachedSheet == nil, let name = response["name"] as? String,
                          self.aiTargets[id]?.token == target.token else {
                        fail("Check this connection again."); return
                    }
                    let alert = NSAlert()
                    alert.messageText = "Connection " + String(number)
                    alert.informativeText = "This name comes from the settings file. It does not verify the publisher. If you don’t recognize it, turn it off in your AI app and restart that app."
                    let label = NSTextField(wrappingLabelWithString:self.displayPath(name.isEmpty ? "(empty name)" : name))
                    label.font = .monospacedSystemFont(ofSize:13, weight:.medium)
                    label.lineBreakMode = .byCharWrapping
                    label.isSelectable = true
                    label.frame = NSRect(x:0, y:0, width:360, height:96)
                    alert.accessoryView = label
                    alert.addButton(withTitle:"Done")
                    alert.addButton(withTitle:"Show in Finder")
                    alert.beginSheetModal(for:self.window) { choice in
                        if choice == .alertSecondButtonReturn {
                            NSWorkspace.shared.activateFileViewerSelecting([file])
                        }
                        reply(["event":"careIdle"])
                    }
                }
            } else {
                guard let kind = target.kind, ["skill", "connection"].contains(kind) else {
                    fail("Manage shared settings in your AI app."); return
                }
                request["kind"] = kind
                let detail = kind == "skill" ? "Move only the SKILL.md instructions. Other files stay in place." :
                    "Move this entire settings file. It contains one connection and no other settings."
                confirm(key:key, title:"Move this file to Quarantine?",
                        body:detail + " Restart your AI app to reload its settings. Already running tools can keep working. You can restore the file from Quarantine.",
                        button:"Quarantine file", paths:[file.path]) {
                    self.query(request, key:key) { _ in
                        reply(["event":"careIdle", "message":"File quarantined. Restart the AI app. Restore from Quarantine if needed.", "aiMoved":true])
                    }
                }
            }
        case "definitionRefresh", "ruleRefresh", "indicatorRefresh":
            reply(["event":"careProgress","message":"Checking for protection updates…"])
            query(["op":op, "force":body["force"] as? Bool == true], key:key) { result in
                reply(["event":"careData", "value":result])
            }
        case "overview", "inventory", "storage", "performance", "updates", "combined", "integrations":
            query(["op":op, "separateUpdates":op == "combined"], key:key) { result in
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
                if op == "combined" { reviewCompleted() }
                if op == "storage" || op == "overview" { value["disk"] = Self.diskSpace() }
                reply(["event":"careData", "op":op, "value":value])
            }
        case "secureDownload":
            guard let url = body["url"] as? String, url.utf8.count <= 8192 else { fail("Enter a public HTTPS URL."); return }
            reply(["event":"careProgress","message":"Preparing a private check…"])
            query(["op":op,"url":url],key:key) { result in
                reply(["event":"careData","value":result])
            }
        case "skillCheck":
            guard let url = body["url"] as? String, url.utf8.count <= 8192 else { fail("Enter a public HTTPS URL."); return }
            skillChecks.insert(key)
            query(["op":op,"url":url,"package":body["package"] as? Bool ?? false], key:key) { value in
                reply(["event":"carePreflight","value":value])
            }
        case "installIntegration":
            guard let host = body["host"] as? String, ["codex","claude"].contains(host) else { fail("Choose a supported host."); return }
            query(["op":op,"host":host], key:key) { _ in
                reply(["event":"careIdle","message":host == "codex" ? "Skill installed for Codex." : "Skill installed for Claude Code."])
            }
        case "connectAssistant":
            guard let host = body["host"] as? String, ["codex","claude"].contains(host),
                  let enable = body["enabled"] as? Bool else { fail("Choose an assistant."); return }
            let name = host == "codex" ? "Codex" : "Claude Code"
            let settings = host == "codex" ? "~/.codex/hooks.json" : "~/.claude/settings.json"
            let application = Bundle.main.bundleURL
            let home = FileManager.default.homeDirectoryForCurrentUser
            let valid = [home.appendingPathComponent("Applications/Mac Scanner.app").path,
                         "/Applications/Mac Scanner.app"]
            guard let identity = launchedBundle, identity == Self.bundleIdentity(),
                  !enable || (valid.contains(application.path) && application.resolvingSymlinksInPath().path == application.path &&
                      FileManager.default.isExecutableFile(atPath:application.appendingPathComponent("Contents/MacOS/SkillCheck").path))
            else { fail("Launch the installed Mac Scanner in Applications to set this up."); return }
            let request: [String:Any] = ["op":"planConnection","host":host,"enabled":enable]
            query(request, key:key) { plan in
                guard let token = plan["token"] as? String, self.window.attachedSheet == nil else {
                    fail("Close the other dialog and try again."); return
                }
                let actions = host == "codex" ? "shell commands" : "shell commands and web fetches"
                let explanation = enable ?
                    "Add a PreToolUse hook to \(settings). It checks proposed \(actions) locally, even when Mac Scanner is closed. Recognized skill requests pause before they run.\n\nPublic skill checks can request files from GitHub and update protection sources. Mac Scanner saves only the latest outcome and time. It never installs a skill. Approve the hook in \(name) if asked." :
                    "Remove only Mac Scanner’s PreToolUse hook from \(settings). Restart \(name) afterward. Other settings and installed skills will stay in place."
                let verb = enable ? "Set up" : "Turn off"
                self.confirm(key:key,title:verb+" automatic checks for "+name+"?",body:explanation,button:verb) {
                    guard identity == Self.bundleIdentity() else { fail("The app changed. Reopen it and try again."); return }
                    self.query(["op":"changeConnection","host":host,"enabled":enable,"token":token],key:key) { result in
                        let note = enable ? "Connection added. Finish setup in "+name+"." : "Automatic checks removed. Restart "+name+"."
                        reply(["event":"careIdle","message":note,"connection":result])
                    }
                }
            }
        case "locate":
            guard let ref = body["ref"] as? [String: Any] else { fail("This action is no longer available. Refresh the view and try again."); return }
            query(["op":"locate","ref":ref], key:key) { value in
                if let paths = value["paths"] as? [String] { NSWorkspace.shared.activateFileViewerSelecting(paths.map { URL(fileURLWithPath:$0) }) }
                reply(["event":"careIdle"])
            }
        case "act":
            let labels = ["trash":"Move to Trash","uninstall":"Uninstall app","quarantine":"Quarantine file",
                          "restore":"Restore file","erase":"Delete permanently","upgrade":"Update app","evict":"Remove local download"]
            guard let ref = body["ref"] as? [String: Any], let action = body["operation"] as? String,
                  let label = labels[action] else { fail("This action is no longer available. Refresh the view and try again."); return }
            self.query(["op":"plan","ref":ref,"action":action], key:key) { plan in
                guard let target = plan["target"] as? String, let note = plan["note"] as? String else { fail("This action is no longer available. Refresh the view and try again."); return }
                self.confirm(key:key, title:label + "?", body:self.displayPath(note) + "\n\n" + self.displayPath(target), button:label) {
                    self.query(["op":"apply","ref":ref,"action":action,"target":target,"expected":plan["expected"] ?? []], key:key) { value in
                        reply(["event":"careApplied","ref":ref,"operation":action,"value":value])
                    }
                }
            }
        case "batch":
            guard let refs = body["refs"] as? [[String:Any]], !refs.isEmpty, refs.count <= 120 else { fail("Choose up to 120 items."); return }
            query(["op":"planBatch","refs":refs], key:key) { plan in
                guard let items = plan["items"] as? [[String:Any]] else { fail("This action is no longer available. Refresh the view and try again."); return }
                let paths = items.compactMap { $0["target"] as? String }
                let bytes = items.reduce(Int64(0)) { $0 + (($1["bytes"] as? NSNumber)?.int64Value ?? 0) }
                let size = ByteCountFormatter.string(fromByteCount:bytes,countStyle:.file)
                self.confirm(key:key, title:"Move " + String(items.count) + (items.count == 1 ? " item" : " items") + " to Trash?",body:"Review the selected paths (" + size + "). Quit any tool that is using them. Each item will be checked again. You can put items back until you empty the Trash.",button:"Move to Trash",paths:paths) {
                    self.query(["op":"applyBatch","items":items], key:key) { value in reply(["event":"careBatch","value":value]) }
                }
            }
        case "quitApp":
            guard let id=body["id"] as? String, let app=running[id], !app.isTerminated else { fail("Refresh activity to see current apps."); return }
            confirm(key:key, title:"Quit " + (app.localizedName ?? "app") + "?", body:"The app will receive a normal quit request and can ask you to save your work.", button:"Request quit") {
                if app.terminate() { reply(["event":"careIdle","message":"Quit requested. Refresh activity to check the result."]) }
                else { fail("The app declined the quit request.") }
            }
        case "open":
            let destinations = ["activity":"file:///System/Applications/Utilities/Activity%20Monitor.app",
                "login":"x-apple.systempreferences:com.apple.LoginItems-Settings.extension",
                "downloads":"x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders",
                "notifications":"x-apple.systempreferences:com.apple.Notifications-Settings.extension",
                "system":"x-apple.systempreferences:com.apple.Software-Update-Settings.extension",
                "privacy":"x-apple.systempreferences:com.apple.preference.security?Privacy",
                "store":"macappstore://showUpdatesPage",
                "trash":FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".Trash").absoluteString]
            if let key = body["destination"] as? String, let dst = destinations[key], let url = URL(string:dst) {
                if !NSWorkspace.shared.open(url) { fail("macOS could not open that destination.") }
                else { reply(["event":"careIdle"]) }
            } else { fail("Unknown macOS destination.") }
        case "uninstallSelf":
            let app = Bundle.main.bundleURL
            guard let identity = launchedBundle, identity == Self.bundleIdentity() else {
                fail("The installed scanner changed. Reopen the current copy before uninstalling."); return
            }
            query(["op":"integrations"],key:key) { connections in
                let states = connections["connections"] as? [String:[String:Any]] ?? [:]
                if states.values.contains(where:{ ["configured","paused"].contains($0["state"] as? String ?? "") }) {
                    fail("Before uninstalling, open AI security and turn off Mac Scanner’s assistant checks. This removes the command that points to this app.")
                    return
                }
                let note = states.values.contains(where:{ $0["state"] as? String == "unavailable" }) ?
                    " Some assistant settings could not be checked. Remove any Mac Scanner hooks in the assistant." : ""
                self.confirm(key:key, title:"Uninstall Mac Scanner?", body:"The app will move to Trash and quit. Your quarantine, reports, definitions, and Homebrew installation will stay in place." + note + "\n\n" + self.displayPath(app.path), button:"Move app to Trash") {
                    var coordination: NSError?
                    var moved = false
                    NSFileCoordinator().coordinate(writingItemAt:app, options:.forDeleting, error:&coordination) { url in
                        guard url.standardizedFileURL == app.standardizedFileURL, identity == Self.bundleIdentity() else {
                            fail("The scanner was moved or replaced. Uninstall was cancelled."); return
                        }
                        do {
                            try OpenAtLogin.set(false)
                            let service = DailyScan.service
                            if service.status == .enabled || service.status == .requiresApproval { try service.unregister() }
                            try FileManager.default.trashItem(at:url,resultingItemURL:nil)
                            moved = true
                        }
                        catch { fail(error.localizedDescription) }
                    }
                    if let err = coordination { fail(err.localizedDescription) }
                    if moved { reply(["event":"careIdle"]); NSApp.terminate(nil) }
                }
            }
        default: fail("Unknown Mac care action.")
        }
    }
}
