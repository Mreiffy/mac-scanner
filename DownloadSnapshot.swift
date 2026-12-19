import Foundation
import Darwin

// The monitor reads metadata only. The scan worker reopens each candidate through
// the Downloads directory, checks its identity and performs the usual update.
struct DownloadSnapshot {
    private struct Stamp: Equatable {
        let inode: UInt64
        let size, seconds, nanos: Int64
    }

    private var previous: [String:Stamp]?
    private var settling = Set<String>()
    private(set) var ready = [String]()

    func isSettled(_ path: String) -> Bool {
        let name = (path as NSString).lastPathComponent
        return previous?[name] != nil && !settling.contains(name)
    }

    mutating func poll(in folder: URL) -> DownloadSnapshot? {
        do {
            try changes(in:folder)
            return self
        } catch { return nil }
    }

    @discardableResult
    mutating func changes(in folder: URL) throws -> [String] {
        let fd = open(folder.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw CocoaError(.fileReadNoPermission) }
        defer { close(fd) }
        var entries = [String:Stamp]()
        ready = []
        let names = try FileManager.default.contentsOfDirectory(atPath:folder.path)
        for name in names where !name.hasPrefix(".") {
            let lower = name.lowercased()
            if [".crdownload",".download",".part",".partial",".tmp"].contains(where:{ lower.hasSuffix($0) }) { continue }
            var st = stat()
            guard fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0,
                  (st.st_mode & S_IFMT) == S_IFREG, st.st_flags & 0x40000000 == 0 else { continue }
            let stamp = Stamp(inode:UInt64(st.st_ino), size:st.st_size,
                              seconds:Int64(st.st_ctimespec.tv_sec), nanos:Int64(st.st_ctimespec.tv_nsec))
            entries[name] = stamp
            if let previous = previous {
                if previous[name] != stamp { settling.insert(name) }
                else if settling.remove(name) != nil { ready.append(folder.appendingPathComponent(name).path) }
            }
        }
        settling.formIntersection(entries.keys)
        previous = entries
        return ready
    }
}

// Main-thread state for one watch session. FreshClam's cooldown applies to the
// whole folder, but each settled file gets its own finite retry budget.
struct DownloadRetries {
    private let delays: [TimeInterval] = [60, 300, 900]
    private var attempts = [String:Int]()
    private(set) var pending = Set<String>()
    private(set) var exhausted = Set<String>()
    private(set) var retryAt: Date?

    mutating func forget<S: Sequence>(_ paths: S) where S.Element == String {
        for path in paths {
            attempts[path] = nil
            pending.remove(path)
            exhausted.remove(path)
        }
    }

    // Called even on quiet polls. A replacement must settle again, and a
    // deleted file, link, placeholder or directory drops out of the watch.
    mutating func collect(_ snapshot: DownloadSnapshot, now: Date = Date()) -> [String] {
        forget(snapshot.ready)
        forget(pending.union(exhausted).filter { !snapshot.isSettled($0) })
        if retryAt == nil { return snapshot.ready }
        pending.formUnion(snapshot.ready)
        guard let due = retryAt, now >= due else { return [] }
        retryAt = nil
        defer { pending.removeAll() }
        return pending.sorted()
    }

    mutating func failed(_ paths: [String], queued: [String], after cooldown: Date?, now: Date = Date()) {
        // A newer change queued during this attempt supersedes that version.
        pending.formUnion(queued)
        var delay = delays[0]
        for path in Set(paths).subtracting(queued) {
            let count = attempts[path, default:0]
            guard count < delays.count else {
                attempts[path] = nil
                exhausted.insert(path)
                continue
            }
            delay = max(delay, delays[count])
            attempts[path] = count + 1
            pending.insert(path)
        }
        retryAt = max(now.addingTimeInterval(delay), cooldown ?? now)
    }
}
