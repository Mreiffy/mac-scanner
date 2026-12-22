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
    var needsConfirmation: Bool { !settling.isEmpty }
    private(set) var ready = [String]()

    // Only pass files that have already settled. Ordinary large ZIPs don't
    // wake the AI worker. Explicit skill files still get a size-limit notice.
    var instructionFiles: [String] {
        ready.filter { path in
            let raw = (path as NSString).lastPathComponent
            let name = raw.lowercased()
            if name.hasSuffix(".zip") {
                return name.contains("skill") || (previous?[raw]?.size ?? .max) <= 2 * 1024 * 1024
            }
            return name.hasSuffix(".md") || name.hasSuffix(".markdown") ||
                name.hasSuffix(".skill") || name == "skills-lock.json"
        }
    }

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
    private var manualChecks = [String:Int]()

    // Only an outstanding download at the start of this scan can be resolved
    // by its result. Replacement, removal and a new watch invalidate the index.
    mutating func beginManualCheck() -> [String] {
        let paths = exhausted.sorted()
        manualChecks = Dictionary(uniqueKeysWithValues:paths.enumerated().map { ($1,$0) })
        return paths
    }

    mutating func resolveManualCheck(_ indices: [Int]) -> Bool {
        let completed = Set(indices)
        let paths = manualChecks.compactMap { completed.contains($0.value) ? $0.key : nil }
        manualChecks.removeAll()
        forget(paths)
        return !paths.isEmpty
    }

    mutating func forget<S: Sequence>(_ paths: S) where S.Element == String {
        for path in paths {
            manualChecks[path] = nil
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

// Directory writes are hints, never authorization. Reconcile on a timer as
// in-place writes, coalesced events and wake from sleep can miss notifications.
final class FolderMonitor {
    private let queue = DispatchQueue(label:"MacScanner.folderEvents", qos:.utility)
    private var generation = 0 // Main thread only.
    private var session: Session?

    func stop() {
        generation += 1
        if let old = session { queue.async { old.cancel() } }
        session = nil
    }

    func start(folder: URL, changed: @escaping (DownloadSnapshot?) -> Void) {
        stop()
        let current = generation
        let fresh = Session(folder:folder, queue:queue) { [weak self] snapshot in
            DispatchQueue.main.async { [weak self] in
                if self?.generation == current { changed(snapshot) }
            }
        }
        session = fresh
        queue.async { fresh.poll() }
    }

    // Reuse the pre-sleep snapshot. Restarting would miss files from the gap.
    func refresh() {
        if let current = session { queue.async { current.soon() } }
    }

    deinit { stop() }

    // Only the serial queue touches the descriptor, timer and snapshot.
    private final class Session {
        let folder: URL
        let queue: DispatchQueue
        let changed: (DownloadSnapshot?) -> Void
        var snapshot = DownloadSnapshot()
        var source: DispatchSourceFileSystemObject?
        var timer: DispatchSourceTimer?
        var imminent = false
        var lastPoll = DispatchTime.now()
        var watchID = 0

        init(folder: URL, queue: DispatchQueue, changed: @escaping (DownloadSnapshot?) -> Void) {
            self.folder = folder
            self.queue = queue
            self.changed = changed
            let timer = DispatchSource.makeTimerSource(queue:queue)
            timer.setEventHandler { [weak self] in self?.poll() }
            self.timer = timer
            timer.resume()
        }

        func cancel() {
            timer?.cancel()
            timer = nil
            source?.cancel()
            source = nil
        }

        func observe() {
            let fd = open(folder.path, O_EVTONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW)
            guard fd >= 0 else { return }
            let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor:fd,
                eventMask:[.write,.rename,.delete,.revoke,.attrib], queue:queue)
            watchID += 1
            let id = watchID
            source.setCancelHandler { close(fd) }
            source.setEventHandler { [weak self] in
                guard let self = self, id == self.watchID, let live = self.source else { return }
                if !live.data.intersection([.rename,.delete,.revoke]).isEmpty {
                    live.cancel()
                    self.source = nil
                }
                self.soon()
            }
            self.source = source
            source.resume()
        }

        func soon() {
            guard !imminent else { return }
            imminent = true
            // Throttle bursts without repeatedly postponing a busy folder.
            let due = max(DispatchTime.now() + .milliseconds(200), lastPoll + .milliseconds(1500))
            timer?.schedule(deadline:due, leeway:.milliseconds(100))
        }

        func poll() {
            guard let timer = timer else { return }
            if source == nil { observe() }
            imminent = false
            let reading = snapshot.poll(in:folder)
            lastPoll = .now()
            timer.schedule(deadline:lastPoll + .seconds(20), leeway:.seconds(1))
            if reading?.needsConfirmation == true { soon() }
            changed(reading)
        }
    }
}
