import Cocoa

final class AppUpdates: NSObject {
    private weak var window: NSWindow?
    private var reveal: (() -> Void)?
    private let item = NSMenuItem()
    private let automatic = NSMenuItem()
    private let settings = UserDefaults.standard
    private let normalTitle = "Check for Mac Scanner Updates…"
    private let installed = Bundle.main.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String ?? ""
    private var timer: Timer?
    private var checking = false
    private var installer: Process?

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
        checkIfDue()
        timer = Timer.scheduledTimer(withTimeInterval:3600,repeats:true) { [weak self] _ in self?.checkIfDue() }
    }

    @objc private func toggle() {
        let enabled = automatic.state != .on
        automatic.state = enabled ? .on : .off
        settings.set(enabled,forKey:"dailyAppUpdates")
        if enabled { checkIfDue() }
    }

    private func checkIfDue() {
        guard automatic.state == .on else { return }
        let last = settings.object(forKey:"lastAppCheck") as? Date ?? .distantPast
        if Date().timeIntervalSince(last) >= 86400 || last > Date() { check(manual:false) }
    }

    @objc private func manual() {
        reveal?()
        check(manual:true)
    }

    private func check(manual: Bool) {
        guard !checking, installer == nil else { return }
        checking = true
        item.title = "Checking for Updates…"
        settings.set(Date(),forKey:"lastAppCheck")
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
                alert.informativeText = "You’re running version \(installed). No newer release is available."
            }
        } catch { alert.informativeText = error.localizedDescription }
        guard let window = window, window.isVisible, window.attachedSheet == nil, manual || (accept != nil && automatic.state == .on && NSApp.isActive) else { return }
        alert.beginSheetModal(for:window) { choice in
            if choice == .alertSecondButtonReturn { accept?() }
        }
    }

    private func download(_ release: UpdateRelease) {
        guard installer == nil, let window = window else { return }
        let process = Process()
        process.executableURL = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/VerifiedInstaller")
        process.arguments = [release.version, String(release.size), release.digest]
        process.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.installer = nil
                self.item.title = self.normalTitle
            }
        }
        do {
            try process.run()
            installer = process
            item.title = "Verifying Mac Scanner \(release.version)…"
        } catch { NSAlert(error:error).beginSheetModal(for:window) }
    }
}
