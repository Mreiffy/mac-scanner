import Cocoa

enum AppCheck: String {
    case never, current, noRelease, available, rateLimited, failed, invalid, wrongMac, deferred

    var interval: TimeInterval {
        switch self {
        case .never: return 0
        case .failed, .rateLimited, .deferred: return 3600
        default: return 86400
        }
    }

    func due(since date: Date, now: Date = Date()) -> Bool {
        now < date || now.timeIntervalSince(date) >= interval
    }

    init(_ error: Error) {
        switch error {
        case UpdateError.unavailable: self = .noRelease
        case UpdateError.rateLimited: self = .rateLimited
        case UpdateError.wrongMac: self = .wrongMac
        case UpdateError.invalid: self = .invalid
        default: self = .failed
        }
    }
}

final class AppUpdates: NSObject {
    private weak var window: NSWindow?
    private var reveal: (() -> Void)?
    var notify: (([String:Any]) -> Void)?
    private let item = NSMenuItem()
    private let automatic = NSMenuItem()
    private let settings = UserDefaults.standard
    private let normalTitle = "Check for Mac Scanner Updates…"
    private let installed = Bundle.main.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String ?? ""
    private var timer: Timer?
    private var checking = false
    private var installer: Process?
    private var status = AppCheck.never
    private var eligibleTeam: String?
    private var offer: UpdateRelease?
    private var daily: Bool { automatic.state == .on }
    private var onQuit: Bool {
        UpdateRelease.permitsInstall(on:eligibleTeam,consent:settings.string(forKey:"installUpdatesTeam"),daily:daily)
    }
    private var last: Date { settings.object(forKey:"lastAppCheck") as? Date ?? .distantPast }

    func add(to menu: NSMenu) {
        item.title = normalTitle
        item.target = self
        item.action = #selector(manual)
        menu.addItem(item)
        automatic.title = "Check Daily for App Updates"
        automatic.target = self
        automatic.action = #selector(toggle)
        automatic.state = settings.bool(forKey:"dailyAppUpdates") ? .on : .off
        menu.addItem(automatic)
    }

    func start(on window: NSWindow, reveal: @escaping () -> Void) {
        self.window = window
        self.reveal = reveal
        if settings.string(forKey:"appCheckVersion") == installed {
            status = AppCheck(rawValue:settings.string(forKey:"appCheckResult") ?? "") ?? .never
            // Never reconstruct an install offer from stored preferences.
            if status == .available { item.title = "Review Available Mac Scanner Update…" }
        }
        if settings.string(forKey:"pendingInstallFrom") == installed {
            status = .deferred
            settings.set(status.rawValue,forKey:"appCheckResult")
        }
        settings.removeObject(forKey:"pendingInstallFrom")
        DispatchQueue.global(qos:.utility).async {
            let team = UpdateRelease.canReplace(Bundle.main.bundleURL) ? (try? UpdateRelease.publisher(notarized:true)) : nil
            DispatchQueue.main.async {
                self.eligibleTeam = team
                self.publish()
            }
        }
        checkIfDue()
    }

    func publish() {
        var event: [String:Any] = ["event":"appUpdateStatus","installed":installed,"daily":daily,
                                    "eligible":eligibleTeam != nil,"onQuit":onQuit,
                                    "status":checking ? "checking" : installer != nil ? "verifying" : status.rawValue]
        if let offer = offer { event["version"] = offer.version }
        if status != .never && last <= Date() { event["checked"] = last.timeIntervalSince1970 * 1000 }
        notify?(event)
    }

    @objc func toggle() {
        setDaily(!daily)
    }

    func setDaily(_ enabled: Bool) {
        guard enabled != daily else { publish(); return }
        automatic.state = enabled ? .on : .off
        settings.set(enabled,forKey:"dailyAppUpdates")
        if !enabled { settings.removeObject(forKey:"installUpdatesTeam") }
        publish()
        checkIfDue()
    }

    func toggleInstall() {
        if onQuit {
            settings.removeObject(forKey:"installUpdatesTeam")
            publish()
            return
        }
        guard let team = eligibleTeam, daily, let window = window, window.attachedSheet == nil else { publish(); return }
        let alert = NSAlert()
        alert.messageText = "Install verified updates after quitting?"
        alert.informativeText = "When a daily check finds a new version, Mac Scanner can download and install it after you quit. Only Apple-notarized releases from the same Developer ID team qualify. The app stays closed until you open it again."
        alert.addButton(withTitle:"Cancel")
        alert.addButton(withTitle:"Install on Quit")
        alert.beginSheetModal(for:window) { [weak self] choice in
            guard let self = self else { return }
            if choice == .alertSecondButtonReturn && self.daily && self.eligibleTeam == team {
                self.settings.set(team,forKey:"installUpdatesTeam")
            }
            self.publish()
        }
    }

    func checkIfDue() {
        timer?.invalidate()
        timer = nil
        guard daily, !checking else { return }
        if installer == nil, status.due(since:last) {
            check(manual:false)
            return
        }
        let delay = max(60, last.addingTimeInterval(status.interval).timeIntervalSinceNow)
        timer = Timer.scheduledTimer(withTimeInterval:delay, repeats:false) { [weak self] _ in
            self?.checkIfDue()
        }
        timer?.tolerance = min(300, delay * 0.05)
    }

    @objc func manual() {
        reveal?()
        if status == .rateLimited && !status.due(since:last) {
            if let window = window, window.attachedSheet == nil {
                NSAlert(error:UpdateError.rateLimited).beginSheetModal(for:window)
            }
            return
        }
        check(manual:true)
    }

    private func check(manual: Bool) {
        guard !checking, installer == nil else { return }
        checking = true
        offer = nil
        item.title = "Checking for Updates…"
        publish()
        let current = installed
        _ = ReleaseTransfer { [weak self] result in
            let parsed = Result { try UpdateRelease.parse(Data(contentsOf:result.get()),installed:current) }
            DispatchQueue.main.async { self?.finish(parsed,manual:manual) }
        }
    }

    private func finish(_ result: Result<UpdateRelease?,Error>, manual: Bool) {
        checking = false
        item.title = normalTitle
        let alert = NSAlert()
        alert.messageText = "Mac Scanner updates"
        alert.addButton(withTitle:"Close")
        var accept: (() -> Void)?
        do {
            if let release = try result.get() {
                offer = release
                status = .available
                item.title = "Mac Scanner \(release.version) Available…"
                if (try? UpdateRelease.publisher()) != nil {
                    let size = ByteCountFormatter.string(fromByteCount:Int64(release.size),countStyle:.file)
                    alert.informativeText = "Version \(release.version) is available (\(size)). Verify the download before deciding whether to install and restart."
                    alert.addButton(withTitle:"Download and verify")
                    accept = { [weak self] in self?.download(release) }
                } else {
                    alert.informativeText = "Version \(release.version) is available. " + UpdateError.untrusted.localizedDescription
                    alert.addButton(withTitle:"View releases")
                    accept = { NSWorkspace.shared.open(UpdateRelease.page) }
                }
            } else {
                status = .current
                alert.informativeText = "You’re running version \(installed). No newer release is available."
            }
        } catch {
            status = AppCheck(error)
            alert.informativeText = error.localizedDescription
        }
        settings.set(Date(),forKey:"lastAppCheck")
        settings.set(installed,forKey:"appCheckVersion")
        settings.set(status.rawValue,forKey:"appCheckResult")
        publish()
        checkIfDue()
        // Background checks update the menu and the page without taking focus.
        guard manual, let window = window, window.isVisible, window.attachedSheet == nil else { return }
        alert.beginSheetModal(for:window) { choice in
            if choice == .alertSecondButtonReturn { accept?() }
            else if self.offer != nil {
                // A manual dismissal also defers this offer on quit.
                self.offer = nil
                self.publish()
            }
        }
    }

    func afterQuit() {
        guard onQuit, let release = offer, status == .available, !status.due(since:last),
              !checking, installer == nil else { return }
        settings.set(installed,forKey:"pendingInstallFrom")
        download(release,afterQuit:true)
    }

    private func download(_ release: UpdateRelease, afterQuit: Bool = false) {
        guard installer == nil, let window = window else { return }
        let process = Process()
        process.executableURL = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/VerifiedInstaller")
        process.arguments = [release.version, String(release.size), release.digest] + (afterQuit ? ["--after-quit"] : [])
        process.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.installer = nil
                self.item.title = self.normalTitle
                self.publish()
            }
        }
        do {
            try process.run()
            // A cancelled manual verification must not relaunch on quit.
            if !afterQuit { offer = nil }
            installer = process
            item.title = "Verifying Mac Scanner \(release.version)…"
            if !afterQuit { publish() }
        } catch {
            if !afterQuit { NSAlert(error:error).beginSheetModal(for:window) }
        }
    }
}
