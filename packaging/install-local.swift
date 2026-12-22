// Stage a tested local build and preserve the existing bundle directory so Finder aliases stay valid.
import AppKit
import Darwin

let fm = FileManager.default
let identifier = "io.github.mreiffy.mac-file-scanner"

func problem(_ message: String) -> NSError {
    NSError(domain: "MacScannerInstaller", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
}

func run(_ tool: String, _ arguments: [String]) throws {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: tool)
    process.arguments = arguments
    try process.run()
    process.waitUntilExit()
    if process.terminationStatus != 0 { throw problem("\(tool) failed with status \(process.terminationStatus).") }
}

func build(at app: URL) throws -> Int {
    for url in [app, app.appendingPathComponent("Contents")] {
        let values = try url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard values.isDirectory == true, values.isSymbolicLink != true else { throw problem("Unexpected application path: " + url.path) }
    }
    let data = try Data(contentsOf: app.appendingPathComponent("Contents/Info.plist"))
    let plist = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String:Any]
    guard plist?["CFBundleIdentifier"] as? String == identifier,
          plist?["CFBundleExecutable"] as? String == "MacScanner",
          let number = plist?["CFBundleVersion"] as? String, let build = Int(number),
          build > 0, String(build) == number else {
        throw problem("The application identity could not be verified at " + app.path)
    }
    return build
}

func running(at app: URL) -> [NSRunningApplication] {
    NSRunningApplication.runningApplications(withBundleIdentifier: identifier).filter {
        $0.processIdentifier != getpid() && $0.bundleURL?.resolvingSymlinksInPath().path == app.resolvingSymlinksInPath().path && !$0.isTerminated
    }
}

func exchange(_ a: URL, _ b: URL) throws {
    if renamex_np(a.path, b.path, UInt32(RENAME_SWAP)) != 0 {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
}

func install(_ source: URL, at target: URL, afterQuit: Bool = false,
             verifyInstalled: ((URL) throws -> Void)? = nil, verify: ((URL) throws -> Void)? = nil) throws {
    guard target.lastPathComponent == "Mac Scanner.app", source.resolvingSymlinksInPath() != target.resolvingSymlinksInPath() else {
        throw problem("Choose the prepared build and a separate Mac Scanner installation.")
    }
    let number = try build(at: source)
    let parent = target.deletingLastPathComponent()
    try fm.createDirectory(at: parent, withIntermediateDirectories: true)
    let staging = parent.appendingPathComponent(".mac-scanner-install-" + UUID().uuidString)
    try fm.createDirectory(at: staging, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    let staged = staging.appendingPathComponent("Mac Scanner.app")
    var keepStaging = false
    defer { if !keepStaging { try? fm.removeItem(at: staging) } }
    try run("/usr/bin/ditto", [source.path, staged.path])
    func checkStaging() throws {
        try run("/usr/bin/codesign", ["--verify", "--all-architectures", "--deep", "--strict", staged.path])
        guard try build(at: staged) == number else { throw problem("The staged build changed during installation.") }
    }
    try checkStaging()

    let state = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("Mac File Scanner")
    try fm.createDirectory(at: state, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    var locks: [Int32] = []
    defer { for fd in locks { close(fd) } }
    for name in ["care.lock", "scan.lock", "preflight-scan.lock"] {
        let lock = open(state.appendingPathComponent(name).path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard lock >= 0 else { throw problem("Could not check whether the scanner is busy.") }
        locks.append(lock)
    }
    var announced = false
    acquireAll: while true {
        for (index, lock) in locks.enumerated() {
            if flock(lock, LOCK_EX | LOCK_NB) == 0 { continue }
            guard errno == EWOULDBLOCK else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
            if afterQuit { throw problem("Another operation is running. Update deferred.") }
            // Let unrelated work continue while the installer waits for this resource.
            for held in locks.prefix(index) { flock(held, LOCK_UN) }
            if !announced {
                print("The update is ready. Waiting for the current scan or file operation to finish.")
                fflush(stdout)
                announced = true
            }
            while flock(lock, LOCK_EX) != 0 { if errno != EINTR { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) } }
            flock(lock, LOCK_UN)
            continue acquireAll
        }
        break
    }

    // An operation may hold a lock for hours. Verify the staged copy again
    // before asking an open app to quit, including for a local installation.
    if announced { try checkStaging() }
    try verify?(staged)
    let replacing = fm.fileExists(atPath: target.path)
    if afterQuit && !replacing { throw problem("The original installation is unavailable.") }
    let installed = target.appendingPathComponent("Contents")
    let replacement = staged.appendingPathComponent("Contents")
    if replacing {
        guard try build(at: target) <= number else { throw problem("A newer build is already installed.") }
        let openApps = running(at: target)
        if afterQuit && !openApps.isEmpty { throw problem("The app reopened. Update deferred.") }
        for app in openApps {
            guard app.terminate() else { throw problem("Finish the open operation and quit Mac Scanner to update it.") }
            let deadline = Date().addingTimeInterval(10)
            while !app.isTerminated && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.1)) }
            guard app.isTerminated else { throw problem("Finish the open operation and quit Mac Scanner to update it.") }
        }
        if !openApps.isEmpty {
            try checkStaging()
            guard try build(at:target) <= number else { throw problem("A newer build is already installed.") }
            try verify?(staged)
        }
        try exchange(installed, replacement)
        keepStaging = true // The previous build remains recoverable through launch verification.
    } else {
        try fm.moveItem(at: staged, to: target)
    }

    do {
        try run("/usr/bin/codesign", ["--verify", "--all-architectures", "--strict", "--deep", target.path])
        guard try build(at:target) == number else { throw problem("The installed build did not match the prepared app.") }
        try verifyInstalled?(target)
        if !afterQuit {
            try run("/usr/bin/open", [target.path])
            let deadline = Date().addingTimeInterval(8)
            while running(at: target).isEmpty && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.1)) }
            guard !running(at: target).isEmpty else { throw problem("macOS could not launch the installed build.") }
        }
    } catch {
        if replacing {
            try exchange(installed, replacement)
            keepStaging = false
            if !afterQuit { try? run("/usr/bin/open", [target.path]) }
        }
        throw error
    }
    if replacing {
        do {
            try fm.trashItem(at: staged, resultingItemURL: nil)
            keepStaging = false
        } catch { print("Previous build retained at " + staged.path) }
    }
    print((afterQuit ? "Installed" : "Installed and opened") + " Mac Scanner build \(number) at " + target.path)
}

#if SCANNER_UPDATER
// A local build has no publisher identity. Refuse before any network or UI.
guard (try? UpdateRelease.publisher()) != nil else {
    fputs("Developer ID required for app updates.\n", stderr)
    exit(1)
}
let quiet = CommandLine.arguments.last == "--after-quit"
if !quiet {
    _ = NSApplication.shared
    NSApp.setActivationPolicy(.accessory)
}
do {
    try VerifiedInstaller().perform()
} catch {
    if quiet { exit(1) }
    let alert = NSAlert()
    alert.messageText = "The update could not be completed"
    alert.informativeText = error.localizedDescription
    NSApp.activate(ignoringOtherApps:true)
    alert.runModal()
    exit(1)
}
#else
do {
    guard CommandLine.arguments.count == 3 else { throw problem("Usage: install-local.swift SOURCE DESTINATION") }
    try install(URL(fileURLWithPath: CommandLine.arguments[1]), at: URL(fileURLWithPath: CommandLine.arguments[2]))
} catch {
    fputs(error.localizedDescription + "\n", stderr)
    exit(1)
}
#endif
