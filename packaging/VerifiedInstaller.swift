// Compiled into the signed direct-edition installer only. No shell, admin
// privileges, caller-selected URL, destination or mount commands.
import AppKit

struct VerifiedInstaller {
    let release: UpdateRelease
    let requirement: String
    let target: URL
    let oldBuild: Int

    static func version(_ url: URL) throws -> String {
        let data = try Data(contentsOf:url.appendingPathComponent("Contents/Info.plist"))
        let plist = try PropertyListSerialization.propertyList(from:data,format:nil) as? [String:Any]
        guard let version = plist?["CFBundleShortVersionString"] as? String else { throw UpdateError.invalid }
        return version
    }

    init() throws {
        let args = CommandLine.arguments
        let team = try UpdateRelease.publisher()
        guard args.count == 4, let size = Int(args[2]), let binary = Bundle.main.executableURL else { throw UpdateError.invalid }
        target = binary.resolvingSymlinksInPath().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        guard target.lastPathComponent == "Mac Scanner.app" else { throw UpdateError.untrusted }
        requirement = "=\(UpdateRelease.developerID) and certificate leaf[subject.OU] = \"\(team)\" and notarized"
        oldBuild = try build(at:target)
        release = try UpdateRelease(version:args[1],size:size,digest:args[3],installed:Self.version(target))
        try verifyApp(target, replacement:false)
    }

    func verifyApp(_ app: URL, replacement: Bool) throws {
        try run("/usr/bin/codesign", ["--verify","--strict","--all-architectures","--deep","-R" + requirement,app.path])
        // Helpers have their own signing identifiers. Bind the outer bundle
        // separately so a different product from the same team is refused.
        try run("/usr/bin/codesign", ["--verify","--strict","--all-architectures","-R=identifier \"\(identifier)\"",app.path])
        try run("/usr/sbin/spctl", ["--assess","--type","execute",app.path])
        let number = try build(at:app)
        if replacement {
            guard number > oldBuild, try Self.version(app) == release.version else { throw UpdateError.invalid }
            let arch = UpdateRelease.arch == "arm64" ? CPU_TYPE_ARM64 : CPU_TYPE_X86_64
            guard Bundle(url:app)?.executableArchitectures?.contains(NSNumber(value:arch)) == true else {
                throw UpdateError.wrongMac
            }
        } else if number != oldBuild { throw UpdateError.invalid }
    }

    func perform() throws {
        let directory = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:directory,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        let mount = directory.appendingPathComponent("volume")
        let image = directory.appendingPathComponent("update.dmg")
        var mounted = false
        defer {
            if mounted {
                do { try run("/usr/bin/hdiutil",["detach",mount.path]); mounted = false }
                catch { fputs("Eject the Mac Scanner disk image in Finder.\n",stderr) }
            }
            if !mounted { try? fm.removeItem(at:directory) }
        }
        let done = DispatchSemaphore(value:0)
        var download: Result<Void,Error> = .failure(UpdateError.download)
        _ = ReleaseTransfer(release:release) { result in
            download = Result { try fm.moveItem(at:result.get(),to:image) }
            done.signal()
        }
        done.wait()
        try download.get()
        try release.verifyDigest(image)
        try run("/usr/bin/codesign", ["--verify","--strict","-R" + requirement,image.path])
        try run("/usr/sbin/spctl", ["--assess","--type","open","--context","context:primary-signature",image.path])
        try fm.createDirectory(at:mount,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        try run("/usr/bin/hdiutil",["attach","-quiet","-readonly","-nobrowse","-noautoopen","-mountpoint",mount.path,image.path])
        mounted = true
        let source = mount.appendingPathComponent("Mac Scanner.app")
        try verifyApp(source,replacement:true)
        let alert = NSAlert()
        alert.messageText = "Install Mac Scanner \(release.version) and restart?"
        alert.informativeText = "The publisher, download and Apple notarization checks passed. Mac Scanner will wait for current scans, then replace the app at \(target.path). Your files and reports stay in place."
        alert.addButton(withTitle:"Cancel")
        alert.addButton(withTitle:"Install and restart")
        NSApp.activate(ignoringOtherApps:true)
        guard alert.runModal() == .alertSecondButtonReturn else { return }
        try install(source,at:target) { staged in
            try verifyApp(target,replacement:false)
            try verifyApp(staged,replacement:true)
        }
    }
}
