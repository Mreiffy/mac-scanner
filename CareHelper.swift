// Native Trash implementation. Recheck the reviewed inode inside file coordination.
import AppKit
import Darwin

func fingerprint(_ path: String) throws -> [String] {
    var s = stat()
    guard lstat(path, &s) == 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
    guard (s.st_mode & S_IFMT) != S_IFLNK else { throw failure("The path became a symbolic link.") }
    func ns(_ t: timespec) -> String { String(Int64(t.tv_sec) * 1_000_000_000 + Int64(t.tv_nsec)) }
    return [String(UInt32(bitPattern: s.st_dev)), String(s.st_ino), String(s.st_size),
            ns(s.st_mtimespec), ns(s.st_ctimespec), String(s.st_mode)]
}

func failure(_ message: String) -> NSError {
    NSError(domain: "MacFileScanner", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
}

do {
    let args = Array(CommandLine.arguments.dropFirst())
    guard args.count == 8, args[0] == "trash" else { throw failure("Expected a confirmed item and its file identity.") }
    let target = URL(fileURLWithPath: args[1])
    let address = target.resolvingSymlinksInPath().standardizedFileURL.path
    guard !["/System", "/bin", "/sbin", "/usr", "/private/etc", "/Library/Apple"].contains(where: { address == $0 || address.hasPrefix($0 + "/") }) else {
        throw failure("This macOS location is protected.")
    }
    let expected = Array(args.dropFirst(2))
    var coordination: NSError?
    var operation: Error?
    NSFileCoordinator().coordinate(writingItemAt: target, options: .forDeleting, error: &coordination) { url in
        do {
            if url.pathExtension.lowercased() == "app" {
                let bundleID = Bundle(url: url)?.bundleIdentifier
                guard let id = bundleID, !id.hasPrefix("com.apple."), id != "io.github.mreiffy.mac-file-scanner" else {
                    throw failure("This app is protected.")
                }
                if !NSRunningApplication.runningApplications(withBundleIdentifier: id).isEmpty {
                    throw failure("Quit the app before uninstalling it.")
                }
            }
            guard try fingerprint(url.path) == expected else { throw failure("The item changed. Review it again.") }
            try FileManager.default.trashItem(at: url, resultingItemURL: nil)
        } catch { operation = error }
    }
    if let err = coordination ?? (operation as NSError?) { throw err }
} catch {
    fputs(error.localizedDescription + "\n", stderr)
    exit(1)
}
