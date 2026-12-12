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

    mutating func changes(in folder: URL) throws -> [String] {
        let fd = open(folder.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw CocoaError(.fileReadNoPermission) }
        defer { close(fd) }
        var entries = [String:Stamp]()
        var ready = [String]()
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
