import AppKit
import ServiceManagement
import WebKit

enum WorkerRuntime {
    static var python: URL {
        let bundled = Bundle.main.resourceURL!.appendingPathComponent("runtime/python/bin/python3")
        return FileManager.default.fileExists(atPath: Bundle.main.resourceURL!.appendingPathComponent("runtime").path) ? bundled : URL(fileURLWithPath: "/usr/bin/python3")
    }
}

final class ScanWebView: WKWebView {
    var receiveFiles: (([URL]) -> Bool)?
    private func files(_ input: NSDraggingInfo) -> [URL] {
        input.draggingPasteboard.readObjects(forClasses: [NSURL.self],
            options: [.urlReadingFileURLsOnly: true]) as? [URL] ?? []
    }
    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        files(sender).isEmpty ? [] : .copy
    }
    override func draggingUpdated(_ sender: NSDraggingInfo) -> NSDragOperation { draggingEntered(sender) }
    override func prepareForDragOperation(_ sender: NSDraggingInfo) -> Bool { !files(sender).isEmpty }
    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool { receiveFiles?(files(sender)) ?? false }
}

enum DailyScan {
    static let service = SMAppService.agent(plistName: "io.github.mreiffy.mac-scanner.quick.plist")
    static func status() -> [String:Any] {
        let state = service.status
        var event: [String:Any] = ["event":"schedule", "enabled": state == .enabled, "approval": state == .requiresApproval]
        if state == .enabled, let next = Calendar.current.nextDate(after: Date(),
            matching: DateComponents(hour: 9, minute: 0), matchingPolicy: .nextTime) {
            event["next"] = ISO8601DateFormatter().string(from: next)
        }
        return event
    }
    static func run() -> Int32 {
        let task = Process()
        task.executableURL = WorkerRuntime.python
        task.arguments = ["-I", "-B", Bundle.main.resourceURL!.appendingPathComponent("scanner.py").path, "quick"]
        do { try task.run(); task.waitUntilExit(); return task.terminationStatus }
        catch { return 2 }
    }
}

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

final class DownloadWatcher {
    private let queue = DispatchQueue(label:"MacScanner.downloads", qos:.utility)
    private var snapshot = DownloadSnapshot()
    private var timer: DispatchSourceTimer?
    private var generation = 0
    var onChange: (([String]?) -> Void)?

    func setEnabled(_ enabled: Bool) {
        generation += 1
        let current = generation
        timer?.cancel()
        timer = nil
        queue.async { self.snapshot = DownloadSnapshot() }
        guard enabled else { return }
        let folder = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads")
        let timer = DispatchSource.makeTimerSource(queue:queue)
        timer.schedule(deadline:.now(), repeating:20, leeway:.seconds(2))
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            let paths = try? self.snapshot.changes(in:folder)
            DispatchQueue.main.async {
                guard current == self.generation else { return }
                self.onChange?(paths)
            }
        }
        self.timer = timer
        timer.resume()
    }
}
