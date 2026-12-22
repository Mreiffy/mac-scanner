import Foundation
import Darwin

/// A hint for idle polling, never an authorization or a clean verdict. The worker
/// records every eligible file, directory, missing root and rules input as it reads.
/// All paths stay native and in memory for at most one watch session.
final class ReviewSnapshot {
    private struct Entry {
        let directory, name, expected: String
    }
    private let entries: [Entry]
    private let created: Date
    private static let lifetime: TimeInterval = 30 * 60

    init?(_ value: Any?, now: Date = Date()) {
        guard let rows = value as? [[String]], !rows.isEmpty, rows.count <= 3100 else { return nil }
        var paths = [Entry]()
        for row in rows {
            guard row.count == 2, row[0].hasPrefix("/"), !row[0].utf8.contains(0),
                  !row[1].isEmpty else { return nil }
            let path = row[0] as NSString
            paths.append(Entry(directory:path.deletingLastPathComponent, name:path.lastPathComponent, expected:row[1]))
        }
        entries = paths
        created = now
    }

    // Keep in sync with Review.observe. Exclude atime so reading a file is quiet.
    static func stamp(_ st: stat) -> String {
        let ctime = st.st_ctimespec, mtime = st.st_mtimespec
        let c = ctime.tv_sec &* 1_000_000_000 &+ ctime.tv_nsec
        let m = mtime.tv_sec &* 1_000_000_000 &+ mtime.tv_nsec
        return "\(UInt32(bitPattern:st.st_dev)):\(st.st_ino):\(st.st_mode):\(st.st_size):\(c):\(m):\(st.st_flags)"
    }

    // Call off the main thread. Never follow a symlink, even in a parent path.
    // One directory descriptor is enough for any number of siblings.
    func unchanged(now: Date = Date()) -> Bool {
        guard now >= created, now.timeIntervalSince(created) < Self.lifetime else { return false }
        var parent: Int32 = -1
        var directory = ""
        defer { if parent >= 0 { close(parent) } }
        for entry in entries {
            if parent < 0 || !entry.directory.utf8.elementsEqual(directory.utf8) {
                if parent >= 0 { close(parent) }
                directory = entry.directory
                parent = open(directory, O_DIRECTORY | O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC)
                if parent < 0 {
                    if errno == ENOENT && entry.expected == "missing" { continue }
                    return false
                }
            }
            var info = stat()
            if fstatat(parent, entry.name, &info, AT_SYMLINK_NOFOLLOW) != 0 {
                if errno == ENOENT && entry.expected == "missing" { continue }
                return false
            }
            if Self.stamp(info) != entry.expected { return false }
        }
        return true
    }
}
