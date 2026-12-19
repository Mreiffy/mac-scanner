import Foundation
import Darwin

struct ScanFailure: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

// One engine per scan. All requests use an app-private socket and read-only
// descriptors. Only the updater contacts the definition service.
final class ScanEngine {
    let directory: URL
    let database: URL
    private let resources = Bundle.main.resourceURL!
    private var socket: String { directory.appendingPathComponent("s").path }
    private var engine: Process?
    private let lock = NSLock()
    private var cancelled = false
    private var active: Process?
    private(set) var retryAfter: Date?

    init(state: URL) throws {
        database = state.appendingPathComponent("definitions", isDirectory: true)
        let fm = FileManager.default
        try fm.createDirectory(at: database, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var template = Array(fm.temporaryDirectory.appendingPathComponent("fw.XXXXXXXX").path.utf8CString)
        guard mkdtemp(&template) != nil else { throw ScanFailure("Cannot create protected temporary storage.") }
        directory = URL(fileURLWithPath:String(cString:template), isDirectory:true)
    }

    func cancel() {
        lock.lock()
        cancelled = true
        if let p = active, p.isRunning { p.terminate() }
        lock.unlock()
    }

    func checkpoint() throws {
        lock.lock()
        defer { lock.unlock() }
        if cancelled { throw CancellationError() }
    }

    func close() {
        if let engine = engine { stop(engine) }
        try? FileManager.default.removeItem(at: directory)
    }

    private func stop(_ proc: Process) {
        lock.lock()
        if active === proc { active = nil }
        if proc.isRunning { proc.terminate() }
        lock.unlock()
        for _ in 0..<40 where proc.isRunning { Thread.sleep(forTimeInterval: 0.1) }
        if proc.isRunning { kill(proc.processIdentifier, SIGKILL) }
        proc.waitUntilExit()
    }

    private func launch(_ tool: String, _ config: String) throws -> Process {
        let certs = resources.appendingPathComponent("certs").path
        let frameworks = Bundle.main.privateFrameworksURL!.path
        guard !frameworks.contains(":"), [certs, directory.path, database.path].allSatisfy({
            !$0.contains(where: { "\"\r\n".contains($0) })
        }) else { throw ScanFailure("Move the app to Applications and retry.") }
        let file = directory.appendingPathComponent(tool + ".conf")
        try ("CVDCertsDirectory \"\(certs)\"\n" + config + "\n").write(to:file, atomically:true, encoding:.utf8)
        let task = Process()
        task.executableURL = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/" + tool)
        task.arguments = ["--config-file=" + file.path] + (tool == "freshclam" ? ["--stdout", "--datadir=" + database.path] : [])
        task.environment = ["CVD_CERTS_DIR":certs, "LD_LIBRARY_PATH":frameworks,
                            "LC_ALL":"C", "TZ":"UTC", "TMPDIR":directory.path, "HOME":NSHomeDirectory()]
        task.currentDirectoryURL = directory
        let log = directory.appendingPathComponent(tool + ".log")
        try Data().write(to:log)
        task.standardOutput = try FileHandle(forWritingTo:log)
        task.standardError = task.standardOutput
        task.standardInput = FileHandle.nullDevice
        lock.lock()
        defer { lock.unlock() }
        if cancelled { throw CancellationError() }
        try task.run()
        active = task
        return task
    }

    private func failure(_ name: String, _ message: String) -> ScanFailure {
        #if ENGINE_TEST
        print((try? String(contentsOf:directory.appendingPathComponent(name + ".log"), encoding:.utf8)) ?? "")
        #endif
        return ScanFailure(message)
    }

    static func confirmed(_ text: String) -> [String:String]? {
        let regex = try! NSRegularExpression(pattern:#"\b(daily|main|bytecode)\.(?:cvd|cld) (?:updated|database is up-to-date) \(version: (\d+)"#)
        let s = text as NSString
        var result = [String:String]()
        for m in regex.matches(in:text, range:NSRange(location:0,length:s.length)) {
            result[s.substring(with:m.range(at:1))] = s.substring(with:m.range(at:2))
        }
        return result.count == 3 ? result : nil
    }

    // The updater runs with TZ=UTC and LC_ALL=C.
    static func cooldown(_ log: String) -> Date? {
        let pattern = #"(?i)cool-down until(?: after)?[: ]+[0-9-]{10} [0-9:]{8}"#
        guard let regex = try? NSRegularExpression(pattern:pattern),
              let match = regex.matches(in:log, range:NSRange(log.startIndex..., in:log)).last,
              let range = Range(match.range, in:log) else { return nil }
        let parser = DateFormatter()
        parser.locale = Locale(identifier:"en_US_POSIX")
        parser.timeZone = TimeZone(secondsFromGMT:0)
        parser.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return parser.date(from:String(log[range].suffix(19)))
    }

    func update() throws -> String {
        let proc = try launch("freshclam", """
        DatabaseMirror database.clamav.net
        MaxAttempts 2
        ConnectTimeout 20
        ReceiveTimeout 90
        """)
        defer { stop(proc) }
        let until = ProcessInfo.processInfo.systemUptime + 900
        while proc.isRunning {
            try checkpoint()
            if ProcessInfo.processInfo.systemUptime > until { throw ScanFailure("Definition check timed out. Try again later.") }
            Thread.sleep(forTimeInterval:0.1)
        }
        try checkpoint()
        let log = try String(contentsOf:directory.appendingPathComponent("freshclam.log"), encoding:.utf8)
        guard proc.terminationStatus == 0, let versions = Self.confirmed(log),
              versions.keys.allSatisfy({ name in
                  ["cvd","cld"].contains { ext in
                      FileManager.default.fileExists(atPath:database.appendingPathComponent(name + "." + ext).path)
                  }
              }) else {
            retryAfter = Self.cooldown(log)
            throw failure("freshclam","Couldn’t confirm the three ClamAV databases. Check your connection and try again later. No files were scanned.")
        }
        return versions["daily"]!
    }

    func prepare() throws {
        guard socket.utf8.count < 104 else { throw ScanFailure("The temporary folder path is too long for a private connection.") }
        let proc = try launch("clamd", """
        LocalSocket "\(socket)"
        LocalSocketMode 600
        DatabaseDirectory "\(database.path)"
        TemporaryDirectory "\(directory.path)"
        Foreground yes
        OfficialDatabaseOnly yes
        AlertExceedsMax yes
        AlertEncrypted yes
        MaxFileSize 1024M
        MaxScanSize 1536M
        MaxScanTime 120000
        MaxThreads 4
        BytecodeMode ForceInterpreter
        SelfCheck 0
        """)
        engine = proc
        for _ in 0..<1600 {
            try checkpoint()
            if !proc.isRunning { break }
            if (try? query(-1)) == "PONG" { return }
            Thread.sleep(forTimeInterval:0.15)
        }
        throw failure("clamd","ClamAV couldn’t load verified definitions. No files were scanned.")
    }

    private func query(_ fd: Int32) throws -> String {
        var buffer = [CChar](repeating:0, count:16384)
        let count = buffer.count
        let result = fw_request(socket, fd, &buffer, count)
        try checkpoint()
        guard result == 0 else { throw ScanFailure("Lost the connection to ClamAV. Scan incomplete.") }
        return String(cString:buffer)
    }

    enum Verdict: Equatable { case clear, match(String), skipped(String) }

    static func verdict(_ line: String) throws -> Verdict {
        guard let prefix = line.range(of:#"^fd\[[0-9]+\]: "#, options:.regularExpression) else {
            throw ScanFailure("Unexpected scanner reply. Scan incomplete.")
        }
        let reply = String(line[prefix.upperBound...])
        if reply == "OK" { return .clear }
        if reply.hasPrefix("Heuristics.Encrypted.") { return .skipped("Encrypted content") }
        if reply.hasPrefix("Heuristics.Limits.Exceeded") { return .skipped("Inspection limit reached") }
        guard reply.hasSuffix(" FOUND") else { return .skipped("Couldn’t inspect file") }
        return .match(String(reply.dropLast(6)))
    }

    func inspect(_ fd: Int32) throws -> Verdict { try Self.verdict(query(fd)) }
}
