import SwiftUI
import Darwin
import Combine

final class Lifetime: NSObject, NSApplicationDelegate {
    static var cancel: (() -> Void)?
    static var quitting = false
    static var moving = false
    static var monitoring = false

    static func finishQuit() {
        if quitting && !moving && cancel == nil { NSApp.reply(toApplicationShouldTerminate:true) }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { !Self.monitoring }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard Self.cancel != nil || Self.moving else { return .terminateNow }
        Self.quitting = true
        Self.cancel?()
        return .terminateLater
    }
}

@MainActor
final class Workspace: ObservableObject {
    #if DEBUG
    // XCTest exercises the same model that drives the menu bar scene.
    static weak var testHost: Workspace?
    #endif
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
    @Published private(set) var folder: URL? { didSet { syncMonitoring() } }
    @Published private(set) var aiFolder: URL? { didSet { syncMonitoring() } }
    @Published private(set) var aiReport: AIReview?
    @Published private(set) var aiComparison = AIReview.Comparison()
    @Published private(set) var aiBaseline: AIReview?
    @Published private(set) var checkingAI = false
    @Published private(set) var identifyingAI = false
    @Published var connectionNames: String?
    @Published var pendingComparison: Date?
    var monitoring: Bool { folder != nil || aiFolder != nil }
    var needsReview: Bool {
        !aiComparison.changes.isEmpty || !aiComparison.warnings.isEmpty || (aiReport?.incomplete ?? 0) > 0 ||
        !retries.exhausted.isEmpty || results.contains { $0.automatic && ($0.report.matches > 0 || $0.report.reviews > 0) }
    }
    let plans: Plans
    private var planUpdates: AnyCancellable?
    private var wake: AnyCancellable?
    private var monitoringTask: Task<Void,Never>?
    private var aiJob: Task<AIReview,Error>?
    private var nameJob: Task<String,Error>?
    private var aiGeneration = 0
    @Published var waiting = 0
    @Published var cancelling = false
    @Published var verifying = false
    @Published private(set) var retries = DownloadRetries()
    private var changed = Set<String>()
    private var watchGeneration = 0
    private let monitor = FolderMonitor()
    let state: URL
    var vault: Quarantine { Quarantine(state:state) }

    init(plans: Plans? = nil) {
        self.plans = plans ?? Plans()
        state = FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0].appendingPathComponent("Fernwatch",isDirectory:true)
        refreshVault()
        planUpdates = self.plans.$active.removeDuplicates().sink { [weak self] active in
            if !active && self?.monitoring == true { self?.stopAll() }
        }
        wake = NSWorkspace.shared.notificationCenter.publisher(for:NSWorkspace.didWakeNotification)
            .receive(on:DispatchQueue.main).sink { [weak self] _ in
                Task { await self?.pollWatches() }
            }
        #if DEBUG
        Self.testHost = self
        #endif
    }

    private func syncMonitoring() {
        Lifetime.monitoring = monitoring
        if monitoring && monitoringTask == nil {
            monitoringTask = Task { [weak self] in
                while !Task.isCancelled {
                    do { try await Task.sleep(for:.seconds(60)) } catch { return }
                    guard self != nil else { return }
                    await self?.pollWatches()
                }
            }
        } else if !monitoring {
            monitoringTask?.cancel()
            monitoringTask = nil
        }
    }

    private func pollWatches() async {
        guard monitoring, !Lifetime.quitting else { return }
        await plans.refresh()
        guard plans.active && !Task.isCancelled else { return }
        if folder != nil { monitor.refresh() }
        if aiFolder != nil { checkAI() }
    }

    func chooseAI() {
        guard plans.active else { return }
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.resolvesAliases = false
        panel.prompt = "Watch AI folder"
        panel.message = "Choose a skills or project folder. Review supported settings and instructions here and in subfolders. Quit to stop."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        startAI(in:url)
    }

    func startAI(in folder: URL) {
        guard plans.active, !Lifetime.quitting else { return }
        stopAI()
        aiFolder = folder
        checkAI()
    }

    func checkAI() {
        guard plans.active, let folder = aiFolder, !checkingAI, !identifyingAI, !Lifetime.quitting else { return }
        checkingAI = true
        let generation = aiGeneration
        let expected = aiBaseline?.rootStamp
        let job = Task.detached(priority:.utility) { try AIReview.read(folder,expected:expected) }
        aiJob = job
        Task { [weak self] in
            let result = await job.result
            guard let self = self, self.aiGeneration == generation, self.plans.active else { return }
            self.checkingAI = false
            self.aiJob = nil
            switch result {
            case .failure(let error):
                self.stopAI()
                self.issue = error.localizedDescription
                NSApp.requestUserAttention(.informationalRequest)
            case .success(let report):
                let diff = report.compared(to:self.aiBaseline)
                let changed = report.files.mapValues(\.digest) != self.aiReport?.files.mapValues(\.digest) ||
                    self.aiReport?.incomplete != report.incomplete
                self.aiReport = report
                self.aiComparison = diff
                // An unrelated skip must not disable comparisons on readable
                // files. Never silently acknowledge a change or a partial pass.
                if self.aiBaseline == nil ||
                    (self.aiBaseline?.incomplete != 0 && report.incomplete == 0 && diff.changes.isEmpty) {
                    self.aiBaseline = report
                }
                if changed && (!diff.changes.isEmpty || !diff.warnings.isEmpty || report.incomplete > 0) && !NSApp.isActive {
                    NSApp.requestUserAttention(.informationalRequest)
                }
            }
        }
    }

    func identify(_ file: URL) {
        guard plans.active, let folder = aiFolder, let latest = aiReport, let old = aiBaseline,
              !checkingAI, !identifyingAI, !Lifetime.quitting else { return }
        identifyingAI = true
        let generation = aiGeneration
        let job = Task.detached(priority:.userInitiated) {
            try latest.identify(in:folder,file:file,since:old)
        }
        nameJob = job
        Task { [weak self] in
            let result = await job.result
            guard let self = self, self.aiGeneration == generation else { return }
            self.identifyingAI = false
            self.nameJob = nil
            switch result {
            case .success(let text): self.connectionNames = text
            case .failure(let error): self.issue = error.localizedDescription
            }
        }
    }

    func acceptComparison(_ date: Date) {
        guard let latest = aiReport, latest.time == date, latest.incomplete == 0, !checkingAI, !identifyingAI else {
            issue = "A newer check is available or the review is incomplete. Review it first."
            return
        }
        aiBaseline = latest
        aiComparison = latest.compared(to:latest)
    }

    func stopAI() {
        aiGeneration += 1
        aiJob?.cancel()
        aiJob = nil
        nameJob?.cancel()
        nameJob = nil
        identifyingAI = false
        connectionNames = nil
        aiFolder = nil
        aiReport = nil
        pendingComparison = nil
        aiComparison = AIReview.Comparison()
        aiBaseline = nil
        checkingAI = false
    }

    func stopAll() {
        stopWatching()
        stopAI()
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
            guard plans.active, !Lifetime.quitting else { return }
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
        guard plans.active, running == nil, !changed.isEmpty, folder != nil, !Lifetime.quitting else { return }
        let items = changed.sorted().map { URL(fileURLWithPath:$0) }
        changed.removeAll()
        waiting = 0
        start(items,automatic:true)
    }

    func start(_ urls: [URL], automatic: Bool = false) {
        guard running == nil, !urls.isEmpty, !Lifetime.quitting,
              !automatic || (plans.active && folder != nil) else { return }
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
                        if !NSApp.isActive && (report.matches > 0 || report.reviews > 0 || report.error != nil) {
                            NSApp.requestUserAttention(.informationalRequest)
                        }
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
