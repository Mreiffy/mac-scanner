// Native Trash implementation. Recheck the reviewed inode inside file coordination.
import AppKit
import Darwin
import ImageIO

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

func photoHashes() throws {
    let paths = try JSONDecoder().decode([String].self, from: FileHandle.standardInput.readDataToEndOfFile())
    var results: [String: [String]] = [:]
    for path in paths.prefix(800) {
        autoreleasepool {
            let options: [CFString: Any] = [kCGImageSourceCreateThumbnailFromImageAlways:true,
                kCGImageSourceCreateThumbnailWithTransform:true, kCGImageSourceThumbnailMaxPixelSize:64]
            guard let src = CGImageSourceCreateWithURL(URL(fileURLWithPath:path) as CFURL, nil),
                  let image = CGImageSourceCreateThumbnailAtIndex(src,0,options as CFDictionary),
                  let buffer = CGContext(data:nil,width:9,height:8,bitsPerComponent:8,bytesPerRow:9,
                      space:CGColorSpaceCreateDeviceGray(),bitmapInfo:CGImageAlphaInfo.none.rawValue),
                  let pixels = buffer.data?.assumingMemoryBound(to:UInt8.self) else { return }
            buffer.draw(image,in:CGRect(x:0,y:0,width:9,height:8))
            var hash: UInt64 = 0, sum = 0
            for y in 0..<8 {
                for x in 0..<8 {
                    let i = y*9+x
                    hash = (hash << 1) | (pixels[i] > pixels[i+1] ? 1 : 0)
                    sum += Int(pixels[i])
                }
            }
            results[path] = [String(hash,radix:16),String(sum/64)]
        }
    }
    FileHandle.standardOutput.write(try JSONEncoder().encode(results))
}

do {
    let args = Array(CommandLine.arguments.dropFirst())
    if args == ["photos"] { try photoHashes(); exit(0) }
    let appData = args.count == 10 && args[0] == "trash" && args[8] == "--app-data"
    guard args.count >= 8, (args.count == 8 || appData), ["trash","evict"].contains(args[0]) else { throw failure("Expected a confirmed item and its file identity.") }
    let target = URL(fileURLWithPath: args[1])
    let address = target.resolvingSymlinksInPath().standardizedFileURL.path
    guard !["/System", "/bin", "/sbin", "/usr", "/private/etc", "/Library/Apple"].contains(where: { address == $0 || address.hasPrefix($0 + "/") }) else {
        throw failure("This macOS location is protected.")
    }
    let expected = Array(args[2..<8])
    if args[0] == "evict" {
        guard try fingerprint(target.path) == expected else { throw failure("The file changed during review.") }
        let flags = try target.resourceValues(forKeys: [.isUbiquitousItemKey,.ubiquitousItemIsUploadedKey,
            .ubiquitousItemIsUploadingKey,.ubiquitousItemHasUnresolvedConflictsKey])
        guard flags.isUbiquitousItem == true, flags.ubiquitousItemIsUploaded == true,
              flags.ubiquitousItemIsUploading == false, flags.ubiquitousItemHasUnresolvedConflicts == false else {
            throw failure("iCloud has not confirmed a fully uploaded, conflict-free copy.")
        }
        try FileManager.default.evictUbiquitousItem(at:target)
        exit(0)
    }
    var coordination: NSError?
    var operation: Error?
    NSFileCoordinator().coordinate(writingItemAt: target, options: .forDeleting, error: &coordination) { url in
        do {
            if appData {
                let id = args[9]
                let fm = FileManager.default
                let installed = NSWorkspace.shared.urlsForApplications(withBundleIdentifier: id).contains { candidate in
                    let path = candidate.resolvingSymlinksInPath().standardizedFileURL
                    guard fm.fileExists(atPath:path.path) else { return false }
                    if let trash = try? fm.url(for:.trashDirectory, in:.userDomainMask, appropriateFor:path, create:false),
                       path.path.hasPrefix(trash.resolvingSymlinksInPath().standardizedFileURL.path + "/") { return false }
                    return true
                }
                guard !installed, NSRunningApplication.runningApplications(withBundleIdentifier:id).isEmpty else {
                    throw failure("macOS still knows an installed or running copy of this app. Its data was kept.")
                }
            }
            if url.pathExtension.lowercased() == "app" {
                let bundleID = Bundle(url: url)?.bundleIdentifier
                guard let id = bundleID, !id.lowercased().hasPrefix("com.apple."), id.lowercased() != "io.github.mreiffy.mac-file-scanner" else {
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
