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
        task.arguments = ["-I", "-B", Bundle.main.resourceURL!.appendingPathComponent("scanner.py").path, "--scheduled-quick"]
        do { try task.run(); task.waitUntilExit(); return task.terminationStatus }
        catch { return 2 }
    }
}

enum OpenAtLogin {
    static var service: SMAppService { SMAppService.mainApp }

    static func status() -> [String:Any] {
        let value = service.status
        return ["event":"loginStatus", "enabled":value == .enabled, "approval":value == .requiresApproval]
    }

    static func set(_ enabled: Bool) throws {
        if enabled { try service.register() }
        else if service.status == .enabled || service.status == .requiresApproval { try service.unregister() }
    }
}

final class DownloadWatcher {
    private let monitor = FolderMonitor()
    var onChange: ((DownloadSnapshot?) -> Void)?

    func refresh() { monitor.refresh() }

    func setEnabled(_ enabled: Bool) {
        guard enabled else { monitor.stop(); return }
        let folder = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads")
        monitor.start(folder:folder) { [weak self] in self?.onChange?($0) }
    }
}
