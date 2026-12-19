import Foundation
import Darwin

/// Only lightweight summaries live in this index. The serial history queue
/// owns the cache. Actions and full reports always come from disk.
final class ScanHistory {
    private struct Entry {
        let stamp: [Int64]
        let summary: [String:Any]
    }

    private let directory: URL
    private var cache = [String:Entry]()

    init(directory: URL) { self.directory = directory }

    private func read(_ id: String) -> [String:Any]? {
        guard UUID(uuidString:id) != nil, id.count == 36 else { return nil }
        let url = directory.appendingPathComponent(id).appendingPathExtension("json")
        guard let data = try? Data(contentsOf:url),
              let report = try? JSONSerialization.jsonObject(with:data) as? [String:Any],
              report["id"] as? String == id else { return nil }
        return report
    }

    private func withActions(_ report: [String:Any], id: String) -> [String:Any] {
        var result = report
        result.removeValue(forKey:"actions")
        guard (report["detections"] as? Int ?? 0) > 0 else { return result }
        let ledger = directory.deletingLastPathComponent().appendingPathComponent("finding-actions")
            .appendingPathComponent(id).appendingPathExtension("json")
        if FileManager.default.fileExists(atPath:ledger.path) {
            if let data = try? Data(contentsOf:ledger),
               let statuses = try? JSONDecoder().decode([String:String].self,from:data) {
                result["actions"] = statuses
            } else { result["actionHistoryUnavailable"] = true }
        }
        return result
    }

    func report(_ id: String) -> [String:Any]? {
        guard let report = read(id) else { return nil }
        return withActions(report,id:id)
    }

    private func summary(_ report: [String:Any]) -> [String:Any] {
        let keys = ["id","scope","automatic","priority","beforeOpening","state","checked","detections","skipped","finished","actionHistoryUnavailable"]
        var row = report.filter { keys.contains($0.key) }
        if let timing = report["timing"] as? [String:Any], let bytes = timing["bytes"] as? NSNumber {
            row["checkedBytes"] = bytes
        }
        if report["scope"] as? String == "custom", let roots = report["roots"] as? [String], let first = roots.first {
            row["first"] = (first as NSString).lastPathComponent
            row["count"] = roots.count
        }
        return row
    }

    func summaries() throws -> (rows: [[String:Any]], incomplete: Bool) {
        let files: [URL]
        do {
            files = try FileManager.default.contentsOfDirectory(at:directory,includingPropertiesForKeys:nil)
        } catch CocoaError.fileReadNoSuchFile {
            cache.removeAll()
            return ([],false)
        }
        var incomplete = false
        var next = [String:Entry]()
        for url in files where url.pathExtension == "json" {
            let id = url.deletingPathExtension().lastPathComponent
            var info = stat()
            guard lstat(url.path,&info) == 0, info.st_mode & S_IFMT == S_IFREG else {
                incomplete = true
                continue
            }
            let stamp: [Int64] = [Int64(info.st_mtimespec.tv_sec), Int64(info.st_mtimespec.tv_nsec),
                                  Int64(info.st_ctimespec.tv_sec), Int64(info.st_ctimespec.tv_nsec),
                                  Int64(bitPattern:UInt64(info.st_ino)), info.st_size]
            if let existing = cache[id], existing.stamp == stamp {
                next[id] = existing
            } else if let report = read(id) {
                next[id] = Entry(stamp:stamp,summary:summary(report))
            } else {
                incomplete = true
            }
        }
        cache = next
        let ordered = next.sorted { a,b in
            if a.value.stamp != b.value.stamp {
                return b.value.stamp.lexicographicallyPrecedes(a.value.stamp)
            }
            return a.key < b.key
        }
        var rows = [[String:Any]]()
        for (id,entry) in ordered {
            // The UI applies the same disposition rules to recent and older
            // reports. A later restore can reopen a finding at any age.
            let older = rows.count >= 30
            if older && (entry.summary["detections"] as? Int ?? 0) == 0 { continue }
            var row = withActions(entry.summary,id:id)
            if older { row["older"] = true }
            rows.append(row)
        }
        return (rows,incomplete)
    }
}
