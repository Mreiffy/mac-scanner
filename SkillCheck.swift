// A local PreToolUse handler. No shell evaluation, permanent process or
// network access on the ordinary-command path. A missing response from a
// hook can let tools proceed, so failures return an explicit denial.
import Foundation
import Darwin

private let replies = [
    "blocked":"Mac Scanner blocked a reported source or file. Do not use this copy. Open AI security in Mac Scanner to check installed skills.",
    "reported":"Mac Scanner found a reported repository. Stop and verify the original publisher before using this skill.",
    "review":"Mac Scanner checked the public source and found something to review. Do not install it or run its helpers. Verify the publisher and the full package first.",
    "publisher":"Mac Scanner checked this listing. A familiar name cannot verify a publisher. Find the original folder on the publisher’s own site and check it separately.",
    "unverified":"Mac Scanner paused this request. Use one public skills.sh listing or original GitHub skill folder at a time. Check private files locally in AI security.",
    "incomplete":"Mac Scanner could not finish checking this action. Keep the skill closed. Open AI security in Mac Scanner and verify the full source before continuing.",
    "checked":"Mac Scanner found no known matches in the checked copy. The original download was paused because it could change. Ask before using mac-scanner-preflight with --keep for an exact checked copy. Never install from a fresh download.",
    "busy":"Mac Scanner is updating. Wait until it reopens before checking the skill.",
    "test":"Mac Scanner received the test. Automatic skill checks are connected for this session. No files were downloaded."
]

private func decide(_ code: String) -> Never {
    if code != "pass" {
        let output = ["hookSpecificOutput":["hookEventName":"PreToolUse", "permissionDecision":"deny",
                    "permissionDecisionReason":replies[code] ?? replies["incomplete"]!]]
        if let data = try? JSONSerialization.data(withJSONObject:output) {
            FileHandle.standardOutput.write(data)
        } else {
            FileHandle.standardError.write(Data("Mac Scanner could not check this action.".utf8))
            exit(2)
        }
    }
    exit(0)
}

private func evaluate() throws -> String {
    let limit = 1024 * 1024
    var payload = Data()
    while let data = try FileHandle.standardInput.read(upToCount:65536), !data.isEmpty {
        guard data.count <= limit - payload.count else { return "incomplete" }
        payload.append(data)
    }
    guard CommandLine.arguments.count == 2, ["claude","codex"].contains(CommandLine.arguments[1]),
          let event = try JSONSerialization.jsonObject(with:payload) as? [String:Any],
          event["hook_event_name"] as? String == "PreToolUse",
          let tool = event["tool_name"] as? String,
          let input = event["tool_input"] as? [String:Any] else { return "incomplete" }
    guard tool == "Bash" || tool == "WebFetch" else { return "pass" }
    guard let text = input[tool == "Bash" ? "command" : "url"] as? String else { return "incomplete" }
    let lower = text.lowercased()
    if tool == "Bash", !lower.contains("skill"), !lower.contains("mac-scanner-check") {
        // Launch the worker only for a possible transfer. Ordinary URLs in
        // log messages or documentation do not need Python, disk or network.
        let transfer = lower.contains("clone") || (lower.contains("://") &&
            (lower.contains("curl") || lower.contains("wget") || lower.contains("gh")))
        if !transfer { return "pass" }
    }

    // Only send the selected field through an anonymous pipe. Never pass the
    // host's cwd, prompts, transcript path, network credentials or tool text
    // in arguments or environment. Ignore the user's Python site and PATH.
    let message = try JSONSerialization.data(withJSONObject:["tool":tool, "text":text])
    guard let executable = Bundle.main.executableURL else { return "incomplete" }
    let resources = executable.deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("Resources")
    let worker = Process()
    let inputPipe = Pipe(), replyPipe = Pipe()
    worker.currentDirectoryURL = resources
    let runtime = resources.appendingPathComponent("runtime")
    worker.executableURL = FileManager.default.fileExists(atPath:runtime.path) ?
        runtime.appendingPathComponent("python/bin/python3") : URL(fileURLWithPath:"/usr/bin/python3")
    worker.arguments = ["-I","-B",resources.appendingPathComponent("assistant_check.py").path,CommandLine.arguments[1]]
    worker.environment = ["HOME":FileManager.default.homeDirectoryForCurrentUser.path,
                          "PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"en_US.UTF-8"]
    worker.standardInput = inputPipe
    worker.standardOutput = replyPipe
    worker.standardError = FileHandle.nullDevice
    let done = DispatchSemaphore(value:0)
    worker.terminationHandler = { _ in done.signal() }
    try worker.run()
    let writer = inputPipe.fileHandleForWriting
    _ = fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1)
    DispatchQueue.global(qos:.userInitiated).async {
        try? writer.write(contentsOf:message)
        try? writer.close()
    }
    guard done.wait(timeout:.now()+115) == .success else {
        if worker.isRunning { worker.terminate() }
        return "incomplete"
    }
    guard worker.terminationStatus == 0,
          let result = try replyPipe.fileHandleForReading.read(upToCount:64),
          let code = String(data:result, encoding:.utf8)?.trimmingCharacters(in:.whitespacesAndNewlines)
        else { return "incomplete" }
    return code
}

decide((try? evaluate()) ?? "incomplete")
