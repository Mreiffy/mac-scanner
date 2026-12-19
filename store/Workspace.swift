import SwiftUI
import Darwin

final class Lifetime: NSObject, NSApplicationDelegate {
    static var cancel: (() -> Void)?
    static var quitting = false
    static var moving = false

    static func finishQuit() {
        if quitting && !moving && cancel == nil { NSApp.reply(toApplicationShouldTerminate:true) }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard Self.cancel != nil || Self.moving else { return .terminateNow }
        Self.quitting = true
        Self.cancel?()
        return .terminateLater
    }
}

final class Monitor {
    private let queue = DispatchQueue(label:"Fernwatch.folder",qos:.utility)
    private var snapshot = DownloadSnapshot()
    private var timer: DispatchSourceTimer?
    private var generation = 0

    func stop() {
        generation += 1
        timer?.cancel()
        timer = nil
    }

    func start(folder: URL, changed: @escaping (DownloadSnapshot?) -> Void) {
        stop()
        let current = generation
        let timer = DispatchSource.makeTimerSource(queue:queue)
        queue.async { self.snapshot = DownloadSnapshot() }
        timer.schedule(deadline:.now(),repeating:20,leeway:.seconds(2))
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            let poll = self.snapshot.poll(in:folder)
            DispatchQueue.main.async {
                if self.generation == current { changed(poll) }
            }
        }
        self.timer = timer
        timer.resume()
    }

    deinit { timer?.cancel() }
}

@MainActor
final class Workspace: ObservableObject {
    enum Page: String, CaseIterable {
        case scan = "Scanner", reports = "Recent scans", vault = "Quarantine", pro = "Folder watch"
        var icon: String {
            switch self {
            case .scan: return "viewfinder"
            case .reports: return "clock.arrow.circlepath"
            case .vault: return "lock.shield"
            case .pro: return "folder.badge.gearshape"
            }
        }
    }
    struct Record: Identifiable {
        let id = UUID()
        let date = Date()
        let report: Report
        let automatic: Bool
    }
    @Published var page = Page.scan
    @Published var showingChecks = false
    @Published var running: Report?
    @Published var results = [Record]()
    @Published var selected: Record?
    @Published var issue: String?
    @Published var held = [HeldFile]()
    @Published var pendingHold: ScanNote?
    @Published var pendingRestore: HeldFile?
    @Published var folder: URL?
    @Published var waiting = 0
    @Published var cancelling = false
    @Published var verifying = false
    @Published private(set) var retries = DownloadRetries()
    private var changed = Set<String>()
    private var watchGeneration = 0
    private let monitor = Monitor()
    let state: URL
    var vault: Quarantine { Quarantine(state:state) }

    init() {
        state = FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0].appendingPathComponent("Fernwatch",isDirectory:true)
        refreshVault()
    }

    private func refreshVault() {
        do { held = try vault.list() } catch { issue = error.localizedDescription }
    }

    private func move(_ action: @escaping (Quarantine) throws -> Void) {
        guard !verifying, !Lifetime.quitting else { return }
        verifying = true
        Lifetime.moving = true
        let storage = vault
        DispatchQueue.global(qos:.userInitiated).async {
            let result = Result { try action(storage) }
            DispatchQueue.main.async {
                self.verifying = false
                Lifetime.moving = false
                if Lifetime.quitting { Lifetime.finishQuit(); return }
                switch result {
                case .success: self.page = .vault
                case .failure(let error): self.issue = error.localizedDescription
                }
                self.refreshVault()
            }
        }
    }

    func hold(_ item: ScanNote) {
        move { try $0.hold(item) }
    }

    func restore(_ item: HeldFile) {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.resolvesAliases = false
        panel.directoryURL = item.original.deletingLastPathComponent()
        panel.message = "Allow access to the original folder. Restoring leaves the file closed."
        panel.prompt = "Restore here"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        move { try $0.restore(item,into:url) }
    }

    func choose(watch: Bool = false) {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = !watch
        panel.resolvesAliases = false
        panel.allowsMultipleSelection = !watch
        panel.prompt = watch ? "Watch folder" : "Scan selection"
        panel.message = watch ? "Choose one folder. Monitoring stops on quit." :
            "Scan selected items locally. Select a containing folder to allow quarantine after confirmation."
        guard panel.runModal() == .OK, let first = panel.urls.first else { return }
        if watch {
            stopWatching()
            folder = first
            monitor.start(folder:first) { [weak self] snapshot in
                guard let self = self else { return }
                guard let snapshot = snapshot else {
                    self.stopWatching()
                    self.issue = "Lost folder access. Choose the folder again to resume."
                    return
                }
                let items = self.retries.collect(snapshot)
                if items.isEmpty { return }
                self.changed.formUnion(items)
                self.waiting = self.changed.count
                self.drain()
            }
        } else {
            start(panel.urls)
        }
    }

    func stopWatching() {
        monitor.stop()
        watchGeneration += 1
        retries = DownloadRetries()
        folder = nil
        changed.removeAll()
        waiting = 0
    }

    private func drain() {
        guard running == nil, !changed.isEmpty, folder != nil, !Lifetime.quitting else { return }
        let items = changed.sorted().map { URL(fileURLWithPath:$0) }
        changed.removeAll()
        waiting = 0
        start(items,automatic:true)
    }

    func start(_ urls: [URL], automatic: Bool = false) {
        guard running == nil, !urls.isEmpty, !Lifetime.quitting else { return }
        let generation = watchGeneration
        do {
            let job = try Inspection(state:state) { [weak self] update in
                DispatchQueue.main.async { self?.running = update }
            }
            running = Report()
            if !automatic { page = .scan; selected = nil }
            Lifetime.cancel = { job.cancel() }
            DispatchQueue.global(qos:.userInitiated).async {
                let report = job.run(urls,filesOnly:automatic)
                DispatchQueue.main.async {
                    Lifetime.cancel = nil
                    self.running = nil
                    let cancelled = self.cancelling
                    self.cancelling = false
                    if Lifetime.quitting {
                        Lifetime.finishQuit()
                        return
                    }
                    let record = Record(report:report,automatic:automatic)
                    self.results.insert(record,at:0)
                    self.results = Array(self.results.prefix(30))
                    if !automatic || self.selected == nil { self.selected = record }
                    if automatic && generation == self.watchGeneration {
                        if report.definitionFailure && !cancelled {
                            self.deferChecks(urls, until:report.retryAfter)
                        } else {
                            self.retries.forget(urls.map(\.path))
                        }
                    }
                    self.drain()
                }
            }
        } catch {
            if automatic { deferChecks(urls, until:nil) }
            issue = error.localizedDescription
        }
    }

    private func deferChecks(_ urls: [URL], until cooldown: Date?) {
        retries.failed(urls.map(\.path), queued:Array(changed), after:cooldown)
        changed.removeAll()
        waiting = 0
    }
}
