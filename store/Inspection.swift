import Foundation
import Darwin

struct FileStamp: Codable, Equatable {
    let device: Int32
    let inode: UInt64
    let size: Int64
    let seconds: Int
    let nanos: Int
    let mode: UInt16

    init(_ info: stat) {
        device = info.st_dev
        inode = info.st_ino
        size = info.st_size
        seconds = info.st_ctimespec.tv_sec
        nanos = info.st_ctimespec.tv_nsec
        mode = info.st_mode
    }
    func sameFile(_ info: stat) -> Bool { info.st_dev == device && info.st_ino == inode }
}

struct ScanNote: Identifiable {
    let id = UUID()
    let url: URL
    let title: String
    var identity: FileStamp?
    var parent: FileStamp?
}

struct Report {
    var checked = 0, skipped = 0, matches = 0, reviews = 0
    var findings = [ScanNote](), warnings = [ScanNote](), gaps = [ScanNote]()
    var latest = ""
    var daily = ""
    var status = "Checking definitions"
    var definitionFailure = false
    var retryAfter: Date?
    var ended = false
    var error: String?
    mutating func recordDetection(_ item: ScanNote) {
        findings.append(item)
        matches = findings.count
    }
    var summary: String {
        if let error = error { return error }
        if !ended { return status }
        if matches > 0 { return matches == 1 ? "1 detection" : "\(matches) detections" }
        if skipped > 0 { return "Scan incomplete" }
        if reviews > 0 { return "Review recommended" }
        if checked == 0 { return "No files to inspect" }
        return "No known matches"
    }
}

struct SkillPatterns: Decodable {
    struct Rule: Decodable { let id: String; let any: [String] }
    let rules: [Rule]
    let version: Int

    static func bundled() throws -> SkillPatterns {
        guard let url = Bundle.main.url(forResource:"skill-rules",withExtension:"json") else {
            throw ScanFailure("The bundled AI rules are missing.")
        }
        let result = try JSONDecoder().decode(Self.self,from:Data(contentsOf:url))
        guard result.version > 0, !result.rules.isEmpty else { throw ScanFailure("AI rules unavailable.") }
        return result
    }

    func review(_ data: Data) -> String? {
        guard let text = String(data:data,encoding:.utf8), !text.contains("\0") else { return "Unreadable Markdown. Review the original." }
        if text.unicodeScalars.contains(where: { $0.properties.generalCategory == .format && $0.value != 0xfeff }) {
            return "Markdown contains invisible formatting."
        }
        let normalized = text.precomposedStringWithCompatibilityMapping.lowercased().split(whereSeparator:\.isWhitespace).joined(separator:" ")
        let hits = rules.filter { $0.any.contains(where:normalized.contains) }
            .map { $0.id.replacingOccurrences(of:"-",with:" ") }
        return hits.isEmpty ? nil : "Review Markdown for " + hits.joined(separator:", ") + "."
    }
}

// File names and findings are never sent to any service. Limit the number of
// pending operations as well as running ones for large directory trees.
final class Inspection: @unchecked Sendable {
    private let engine: ScanEngine
    private let rules: SkillPatterns
    private let state: URL
    private var report = Report()
    private let lock = NSLock()
    private var failure: Error?
    private var lastUpdate = 0.0
    private let progress: (Report) -> Void
    private let big = DispatchSemaphore(value:1)

    init(state: URL, progress: @escaping (Report) -> Void) throws {
        self.state = state
        self.progress = progress
        rules = try .bundled()
        engine = try ScanEngine(state:state)
    }

    func cancel() { engine.cancel() }

    private func check() throws {
        lock.lock()
        let err = failure
        lock.unlock()
        if let err = err { throw err }
        try engine.checkpoint()
    }

    private func update(_ body: (inout Report) -> Void) {
        lock.lock()
        defer { lock.unlock() }
        body(&report)
        let now = ProcessInfo.processInfo.systemUptime
        if now - lastUpdate > 0.20 {
            lastUpdate = now
            // The progress view needs totals only. Keep the growing arrays
            // private to the worker until it hands back the final report.
            var snapshot = report
            snapshot.findings = []
            snapshot.warnings = []
            snapshot.gaps = []
            progress(snapshot)
        }
    }

    private func skip(_ url: URL, _ reason: String) {
        update { r in
            r.skipped += 1
            if r.gaps.count < 50 { r.gaps.append(ScanNote(url:url,title:reason)) }
        }
    }

    func run(_ roots: [URL], filesOnly: Bool = false) -> Report {
        defer { engine.close() }
        let machine = ProcessInfo.processInfo
        let capacity = min(machine.isLowPowerModeEnabled ? 2 : 4, max(1,machine.activeProcessorCount / 2),
                           max(1,Int(machine.physicalMemory / 4_294_967_296)))
        let slots = DispatchSemaphore(value:capacity)
        let group = DispatchGroup()
        let queue = DispatchQueue.global(qos:.userInitiated)
        do {
            progress(report)
            do {
                report.daily = try engine.update()
            } catch {
                report.definitionFailure = !(error is CancellationError)
                report.retryAfter = engine.retryAfter
                throw error
            }
            report.status = "Loading ClamAV"
            progress(report)
            try engine.prepare()
            report.status = "Inspecting files"
            progress(report)
            func submit(_ url: URL, _ info: stat) throws {
                try check()
                if info.st_mode & S_IFMT != S_IFREG { skip(url,"Link or special file"); return }
                if info.st_flags & 0x40000000 != 0 { skip(url,"Cloud content is not downloaded"); return }
                if info.st_size > 1_073_741_824 { skip(url,"Over the 1 GiB limit"); return }
                while slots.wait(timeout:.now() + 0.2) == .timedOut { try check() }
                queue.async(group:group) {
                    defer { slots.signal() }
                    let large = info.st_size >= 134_217_728
                    if large { self.big.wait() }
                    defer { if large { self.big.signal() } }
                    do {
                        try self.check()
                        try self.inspect(url,FileStamp(info))
                    } catch {
                        self.lock.lock()
                        if self.failure == nil { self.failure = error }
                        self.lock.unlock()
                    }
                }
            }
            let ordered = roots.sorted { $0.path.count < $1.path.count }
            var processed = [String]()
            for url in ordered {
                try check()
                if !filesOnly && processed.contains(where:{ url.path.hasPrefix($0) }) { continue }
                if url.path == state.path || url.path.hasPrefix(state.path + "/") {
                    skip(url,"This app’s own data is excluded"); continue
                }
                var root = stat()
                guard lstat(url.path,&root) == 0 else { skip(url,"No access or file moved"); continue }
                if filesOnly || root.st_mode & S_IFMT != S_IFDIR {
                    try submit(url,root)
                    continue
                }
                if root.st_flags & 0x40000000 != 0 { skip(url,"Cloud folder is not downloaded"); continue }
                processed.append(url.path == "/" ? "/" : url.path + "/")
                guard let walker = FileManager.default.enumerator(at:url,includingPropertiesForKeys:[],options:[],
                    errorHandler:{ item,_ in self.skip(item,"Cannot list this location"); return true }) else {
                    skip(url,"Cannot open folder"); continue
                }
                while let item = walker.nextObject() as? URL {
                    try check()
                    var info = stat()
                    if item.path == state.path || item.path == engine.directory.path {
                        walker.skipDescendants()
                    } else if lstat(item.path,&info) != 0 {
                        walker.skipDescendants()
                        skip(item,"Cannot read file information")
                    } else if info.st_mode & S_IFMT == S_IFDIR {
                        if info.st_flags & 0x40000000 != 0 || info.st_dev != root.st_dev {
                            walker.skipDescendants()
                            skip(item,"Cloud folder or separate disk")
                        }
                    } else {
                        try submit(item,info)
                    }
                }
            }
            group.wait()
            try check()
        } catch {
            group.wait()
            report.error = error is CancellationError ? "Scan cancelled" : error.localizedDescription
        }
        report.ended = true
        return report
    }

    private func inspect(_ url: URL, _ original: FileStamp) throws {
        let fd = open(url.path,O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { skip(url,"Couldn’t open file"); return }
        defer { Darwin.close(fd) }
        var st = stat()
        guard fstat(fd,&st) == 0, FileStamp(st) == original else { skip(url,"File changed before inspection"); return }
        update { $0.latest = url.lastPathComponent }
        var matches = [String](), gaps = [String]()
        func evaluate(_ handle: Int32, _ suffix: String) throws {
            switch try engine.inspect(handle) {
            case .match(let name): matches.append(name + suffix)
            case .skipped(let reason): gaps.append(reason + suffix)
            case .clear: break
            }
        }
        try evaluate(fd,"")
        let fork = open(url.path + "/..namedfork/rsrc",O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)
        if fork >= 0 {
            defer { Darwin.close(fork) }
            var meta = stat()
            if fstat(fork,&meta) != 0 || meta.st_size > 1_073_741_824 {
                gaps.append("Unreadable or oversized resource fork")
            } else if meta.st_size > 0 { try evaluate(fork," (resource fork)") }
        } else if ![ENOENT,ENOTDIR,ENOTSUP].contains(errno) {
            gaps.append("Couldn’t read resource fork")
        }
        var review: String?
        if AIFile.supports(url) {
            if let data = LocalReview.read(fd) {
                let result = AIFile(url,data,rules)
                if !result.signals.isEmpty { review = result.signals.sorted().joined(separator:" ") }
                if result.incomplete { gaps.append("AI settings or instructions could not be fully reviewed") }
            } else { gaps.append("AI review unavailable or over 2 MiB") }
        }
        var parent = stat()
        let stable = fstat(fd,&st) == 0 && FileStamp(st) == original &&
            lstat(url.path,&st) == 0 && FileStamp(st) == original
        if !stable { gaps.append("File changed during inspection") }
        let actionable = stable && st.st_nlink == 1 && lstat(url.deletingLastPathComponent().path,&parent) == 0
        if !gaps.isEmpty { skip(url,gaps.joined(separator:" · ")) }
        update { r in
            if gaps.isEmpty || !matches.isEmpty { r.checked += 1 }
            if !matches.isEmpty {
                r.recordDetection(ScanNote(url:url,title:matches.joined(separator:", "),
                    identity:actionable ? original : nil,parent:actionable ? FileStamp(parent) : nil))
            }
            if let review = review {
                r.reviews += 1
                r.warnings.append(ScanNote(url:url,title:review))
            }
        }
    }
}
