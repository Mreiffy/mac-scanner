import Foundation
import CryptoKit
import Darwin

/// Only fixed descriptions and fingerprints leave the local parser. A connection
/// is a setting, not proof of a running process or an effective permission.
struct AIFile {
    let digest: Data
    var links = [Data:Data]()
    var signals = Set<String>()
    var incomplete = false
    static let settings: Set<String> = [".mcp.json","mcp.json","claude_desktop_config.json",
                                        "settings.json","settings.local.json","hooks.json"]

    static func supports(_ file: URL) -> Bool {
        settings.contains(file.lastPathComponent.lowercased()) || ["md","markdown","mdc"].contains(file.pathExtension.lowercased())
    }

    init(_ file: URL, _ bytes: Data, _ rules: SkillPatterns, identify: ((Data,String) -> Void)? = nil) {
        digest = Data(SHA256.hash(data:bytes))
        guard Self.settings.contains(file.lastPathComponent.lowercased()) else {
            if let reason = rules.review(bytes) { signals.insert(reason) }
            if String(data:bytes,encoding:.utf8) == nil || bytes.contains(0) { incomplete = true }
            return
        }
        guard String(data:bytes,encoding:.utf8) != nil,
              let root = (try? JSONSerialization.jsonObject(with:bytes)) as? [String:Any] else {
            incomplete = true
            return
        }
        // Foundation can coalesce duplicate keys. Count separators outside
        // strings and reject any mismatch with the decoded object tree.
        var quoted = false, escaped = false, keys = 0
        for byte in bytes {
            if escaped { escaped = false }
            else if quoted && byte == 92 { escaped = true }
            else if byte == 34 { quoted.toggle() }
            else if byte == 58 && !quoted { keys += 1 }
        }
        var stack: [(Any, [String])] = [(root, [])]
        var remaining = 10000
        while let (value, location) = stack.popLast() {
            if location.count > 32 { incomplete = true; return }
            if let array = value as? [Any] {
                remaining -= array.count
                if remaining < 0 { incomplete = true; return }
                for (n, child) in array.enumerated() { stack.append((child,location+[String(n)])) }
            }
            guard let object = value as? [String:Any] else { continue }
            remaining -= object.count
            if remaining < 0 { incomplete = true; return }
            keys -= object.count
            for (name, item) in object {
                guard name.utf8.count <= 512 else { incomplete = true; continue }
                stack.append((item,location+[name]))
                let key = name.lowercased().filter { $0 != "_" && $0 != "-" }
                switch key {
                case "mcpservers", "servers":
                    guard let servers = item as? [String:Any] else { incomplete = true; continue }
                    for (server, raw) in servers {
                        guard links.count < 1024, server.utf8.count <= 512, let settings = raw as? [String:Any] else { incomplete = true; continue }
                        for flag in ["disabled","enabled"] where settings[flag] != nil {
                            if !Self.isFlag(settings[flag],true) && !Self.isFlag(settings[flag],false) {
                                incomplete = true
                            }
                        }
                        if Self.isFlag(settings["disabled"],true) || Self.isFlag(settings["enabled"],false) { continue }
                        guard let identity = try? JSONEncoder().encode(location+[name,server]),
                              let value = try? JSONSerialization.data(withJSONObject:settings,options:.sortedKeys) else {
                            incomplete = true; continue
                        }
                        let id = Data(SHA256.hash(data:identity))
                        links[id] = Data(SHA256.hash(data:value))
                        identify?(id,server)
                        check(settings)
                    }
                case "hooks", "pretooluse", "posttooluse", "sessionstart":
                    if (item as? [String:Any])?.isEmpty != true && (item as? [Any])?.isEmpty != true {
                        signals.insert("An automatic action is configured. Verify when it runs.")
                    }
                case "approvalpolicy", "permissionmode", "defaultmode", "sandboxmode", "autoapprove":
                    if Self.isFlag(item,true) || ["never","danger-full-access","bypasspermissions","dontask","yolo"].contains((item as? String)?.lowercased() ?? "") {
                        signals.insert("An approval or sandbox can be bypassed. Require confirmation.")
                    }
                case "allow", "allowedtools", "alwaysallow":
                    let list = (item as? [String]) ?? [(item as? String) ?? ""]
                    if list.contains(where:{ ["*","all","bash","bash(*)","shell","write","edit"].contains($0.lowercased()) }) {
                        signals.insert("Broad tool access is requested. Limit it to the project.")
                    }
                default: break
                }
            }
        }
        if keys != 0 {
            incomplete = true
            links.removeAll()
        }
    }

    private static func isFlag(_ value: Any?, _ expected: Bool) -> Bool {
        guard let n = value as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return false }
        return n.boolValue == expected
    }

    private mutating func check(_ settings: [String:Any]) {
        if let command = settings["command"] as? String, !command.isEmpty {
            signals.insert("A connection can start a local command. Verify its source.")
        } else if settings["url"] == nil || settings["command"] != nil { incomplete = true }
        if let raw = settings["url"] {
            guard let address = raw as? String, let url = URLComponents(string:address),
                  let host = url.host?.lowercased(), !host.isEmpty,
                  let scheme = url.scheme?.lowercased(), ["https","http"].contains(scheme) else {
                incomplete = true; return
            }
            if !["localhost","127.0.0.1","::1","[::1]"].contains(host) {
                signals.insert("A remote service may receive tool inputs. Check its publisher.")
                if scheme == "http" { signals.insert("A connection uses unencrypted HTTP.") }
            }
            if url.user != nil || url.password != nil || url.query != nil {
                signals.insert("The address includes parameters or credentials. Limit the data you share.")
            }
        }
        if ["env","env_vars","headers","http_headers","bearer_token_env_var"].contains(where:{ settings[$0] != nil }) {
            signals.insert("A connection passes headers or environment settings. Limit access to secrets.")
        }
        if let args = settings["args"] {
            guard let list = args as? [String] else { incomplete = true; return }
            if list.contains(where:{ ["/","/Users","/Users/","~","~/","$HOME","${HOME}"].contains($0) }) {
                signals.insert("A command references a broad file location. Restrict it to a project.")
            }
        }
    }
}

struct AIReview {
    let time = Date()
    private(set) var rootStamp: FileStamp?
    var files = [URL:AIFile]()
    var gaps = [ScanNote]()
    var incomplete = 0

    mutating func skip(_ url: URL, _ text: String) {
        incomplete += 1
        if gaps.count < 50 { gaps.append(ScanNote(url:url,title:text)) }
    }

    struct Comparison {
        var changes = [ScanNote]()
        var warnings = [ScanNote]()
        var connections = 0
    }

    func compared(to previous: AIReview?) -> Comparison {
        var result = Comparison()
        for url in files.keys.sorted(by:{ $0.path < $1.path }) {
            guard let entry = files[url] else { continue }
            result.connections += entry.links.count
            if !entry.signals.isEmpty {
                result.warnings.append(ScanNote(url:url,title:entry.signals.sorted().joined(separator:" ")))
            }
            guard let previous = previous, !entry.incomplete else { continue }
            // The first pass might have skipped a linked or unreadable entry.
            // Compare its readable subset without claiming when a file appeared.
            let before = previous.files[url].flatMap { $0.incomplete ? nil : $0 }
            guard before?.digest != entry.digest else { continue }
            var notes = [before == nil ? (previous.incomplete > 0 ? "First seen in this check." : "File added.") : "File changed."]
            let oldLinks = before?.links ?? [:]
            let added = entry.links.keys.filter { oldLinks[$0] == nil }.count
            let edited = entry.links.filter { oldLinks[$0.key] != nil && oldLinks[$0.key] != $0.value }.count
            let gone = oldLinks.keys.filter { entry.links[$0] == nil }.count
            if added > 0 && (before != nil || previous.incomplete == 0) {
                notes.append(added == 1 ? "One new connection." : String(added) + " new connections.")
            }
            if edited > 0 { notes.append("Connections changed · " + String(edited)) }
            if gone > 0 { notes.append("Removed or disabled · " + String(gone)) }
            if let prior = before {
                let new = entry.signals.subtracting(prior.signals)
                if !new.isEmpty { notes.append("New signals · " + new.sorted().joined(separator:" ")) }
                if !prior.signals.subtracting(entry.signals).isEmpty {
                    notes.append("A previous warning no longer appears. Verify permissions in your AI app.")
                }
            }
            result.changes.append(ScanNote(url:url,title:notes.joined(separator:" ")))
        }
        if let previous = previous, incomplete == 0 {
            for url in previous.files.keys.sorted(by:{ $0.path < $1.path }) where files[url] == nil && previous.files[url]?.incomplete == false {
                result.changes.append(ScanNote(url:url,title:"File removed or renamed."))
            }
        }
        return result
    }
}

extension AIReview {
    func canIdentify(_ file: URL, since previous: AIReview?) -> Bool {
        guard let old = previous, let item = files[file], !item.incomplete else { return false }
        let prior = old.files[file]?.links ?? [:]
        return item.links.contains { prior[$0.key] != $0.value }
    }

    /// The report stores hashes only. On request, repeat the same guarded
    /// traversal and show names only for the matching, unchanged file.
    func identify(in root: URL, file: URL, since previous: AIReview) throws -> String {
        let stale = ScanFailure("This review has changed. Check the folder again.")
        guard rootStamp != nil, canIdentify(file,since:previous), let item = files[file] else { throw stale }
        let prior = previous.files[file]?.links ?? [:]
        var names = [String]()
        let latest = try AIReview.read(root,expected:rootStamp) { url,id,name in
            guard url == file, item.links[id] != nil, prior[id] != item.links[id] else { return }
            // A settings key is untrusted text. Keep control and directional
            // characters out of the native dialog and never show endpoints.
            let label = name.unicodeScalars.map { scalar -> String in
                switch scalar.properties.generalCategory {
                case .control,.format,.lineSeparator,.paragraphSeparator:
                    return "\\u{" + String(scalar.value,radix:16) + "}"
                default: return scalar == "\\" ? "\\\\" : String(scalar)
                }
            }.joined()
            names.append(label.isEmpty || label.count > 160 ? "(Check the name in settings)" : label)
        }
        guard latest.files[file]?.digest == item.digest, latest.files[file]?.incomplete == false,
              !names.isEmpty else { throw stale }
        let remaining = names.count > 10 ? "\nCheck settings for \(names.count - 10) more." : ""
        return names.sorted().prefix(10).map { "• " + $0 }.joined(separator:"\n") + remaining
    }

    /// Walk only a folder the user selected. Pin every directory with an
    /// open descriptor and never follow links, make network calls or run tools.
    static func read(_ root: URL, expected: FileStamp? = nil,
                     identify: ((URL,Data,String) -> Void)? = nil) throws -> AIReview {
        let rules = try SkillPatterns.bundled()
        let flags = O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC
        let fd = open(root.path, flags | O_DIRECTORY)
        guard fd >= 0 else { throw ScanFailure("Folder access was lost. Choose the AI folder again.") }
        defer { Darwin.close(fd) }
        var result = AIReview()
        var remaining = 3000, budget: Int64 = 32 * 1024 * 1024
        var rootInfo = stat()
        guard fstat(fd,&rootInfo) == 0, rootInfo.st_flags & 0x40000000 == 0 else {
            throw ScanFailure("Choose a folder stored on this Mac.")
        }
        if let expected = expected, !expected.sameFile(rootInfo) {
            throw ScanFailure("The selected folder was replaced. Choose the AI folder again.")
        }
        result.rootStamp = FileStamp(rootInfo)
        func walk(_ directory: Int32, _ folder: URL, _ depth: Int) throws {
            let copy = dup(directory)
            guard copy >= 0, let stream = fdopendir(copy) else {
                if copy >= 0 { Darwin.close(copy) }
                result.skip(folder,"Cannot list folder")
                return
            }
            defer { closedir(stream) }
            var original = stat()
            guard fstat(directory,&original) == 0 else { result.skip(folder,"Cannot verify folder"); return }
            while remaining >= 0 {
                try Task.checkCancellation()
                errno = 0
                guard let entry = readdir(stream) else {
                    if errno != 0 { result.skip(folder,"Folder listing incomplete") }
                    break
                }
                let name = withUnsafePointer(to:&entry.pointee.d_name) { ptr in
                    ptr.withMemoryRebound(to:CChar.self,capacity:1024) { String(validatingUTF8:$0) }
                }
                guard let name = name else { result.skip(folder,"Unreadable name"); continue }
                if name == "." || name == ".." { continue }
                remaining -= 1
                if remaining < 0 { result.skip(folder,"3,000 entry limit reached. Choose a smaller folder."); break }
                let file = folder.appendingPathComponent(name)
                var info = stat()
                guard fstatat(directory,name,&info,AT_SYMLINK_NOFOLLOW) == 0 else {
                    result.skip(file,"Couldn’t verify this item"); continue
                }
                let isFolder = info.st_mode & S_IFMT == S_IFDIR
                if info.st_mode & S_IFMT == S_IFLNK { result.skip(file,"Symbolic link skipped"); continue }
                if !isFolder && !AIFile.supports(file) { continue }
                guard info.st_dev == rootInfo.st_dev, info.st_flags & 0x40000000 == 0,
                      isFolder || info.st_mode & S_IFMT == S_IFREG else {
                    result.skip(file,"Separate disk, cloud placeholder or special file"); continue
                }
                if isFolder {
                    if depth >= 6 { result.skip(file,"Folder nesting limit reached"); continue }
                } else {
                    guard info.st_size > 0 && info.st_size <= Int64(LocalReview.maxBytes) else {
                        result.skip(file,"Empty file or over 2 MiB"); continue
                    }
                    budget -= info.st_size
                    if budget < 0 {
                        result.skip(folder,"32 MiB review limit reached. Choose a smaller folder.")
                        remaining = -1
                        break
                    }
                }
                let child = openat(directory,name,flags | (isFolder ? O_DIRECTORY : 0))
                guard child >= 0 else { result.skip(file,"Couldn’t open this item"); continue }
                defer { Darwin.close(child) }
                var check = stat()
                guard fstat(child,&check) == 0, FileStamp(info) == FileStamp(check) else {
                    result.skip(file,"Changed before review"); continue
                }
                if isFolder { try walk(child,file,depth+1) }
                else if let data = LocalReview.read(child) {
                    let item = AIFile(file,data,rules) { id,name in identify?(file,id,name) }
                    result.files[file] = item
                    if item.incomplete { result.skip(file,"Incomplete AI settings or text. Check the original.") }
                } else { result.skip(file,"Couldn’t read a stable file") }
                guard fstatat(directory,name,&check,AT_SYMLINK_NOFOLLOW) == 0, FileStamp(info) == FileStamp(check) else {
                    result.files.removeValue(forKey:file)
                    result.skip(file,"Changed during review")
                    continue
                }
            }
            var current = stat()
            if fstat(directory,&current) != 0 || FileStamp(original) != FileStamp(current) {
                result.skip(folder,"Folder changed. Check again.")
            }
        }
        try walk(fd,root,0)
        var current = stat()
        guard lstat(root.path,&current) == 0, FileStamp(rootInfo).sameFile(current) else {
            throw ScanFailure("The selected folder changed. Choose it again.")
        }
        return result
    }
}
