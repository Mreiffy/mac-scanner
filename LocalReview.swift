import Foundation
import Darwin
import SwiftUI

struct LocalReview {
    let title: String
    let notes: [String]
    static let maxBytes = 2 * 1024 * 1024

    // The direct app's address-only sheet must never send a URL to a worker
    // or a network service. Read only the source fields of its bundled data.
    struct SkillSources: Decodable {
        let hosts, repositories, under_review: Set<String>
        static let bundled: SkillSources? = {
            guard let url = Bundle.main.url(forResource:"leaderboardcoup", withExtension:"json", subdirectory:"definitions"),
                  let data = try? Data(contentsOf:url) else { return nil }
            return try? JSONDecoder().decode(SkillSources.self, from:data)
        }()

        func warning(host: String, path: String) -> String? {
            let blocked = "This source was reported in the skills.sh attack. Don’t use the skill. Check installed skills in AI security."
            if hosts.contains(host) { return blocked }
            let directory = host == "skills.sh" || host == "www.skills.sh"
            guard directory || ["github.com","www.github.com","api.github.com","raw.githubusercontent.com",
                                "codeload.github.com"].contains(host) else { return nil }
            var parts = [String]()
            for part in path.lowercased().replacingOccurrences(of:"\\",with:"/").split(separator:"/") {
                if part == ".." { _ = parts.popLast() }
                else if part != "." { parts.append(String(part)) }
            }
            if host == "api.github.com" {
                guard parts.first == "repos" else { return nil }
                parts.removeFirst()
            }
            if parts.count >= 2 {
                if directory && parts[0] == "site" && hosts.contains(parts[1].trimmingCharacters(in:CharacterSet(charactersIn:"."))) {
                    return blocked
                }
                var repo = parts[0] + "/" + parts[1]
                if repo.hasSuffix(".git") { repo.removeLast(4) }
                if repositories.contains(repo) { return blocked }
                if under_review.contains(repo) { return "Researchers flagged this repository for review. Verify the publisher before installing." }
            }
            return directory ? "A ranking can’t verify a publisher. Use AI security → Check a skill link to inspect the package." : nil
        }
    }

    static func link(_ input: String) -> LocalReview {
        let value = input.trimmingCharacters(in:.whitespacesAndNewlines)
        let invalid = LocalReview(title:"Couldn’t read this link", notes:["Paste one complete web address beginning with https:// or http://."])
        guard !value.isEmpty, value.utf8.count <= 8192,
              !value.unicodeScalars.contains(where: {
                  $0.properties.generalCategory == .format || $0.properties.generalCategory == .control ||
                  $0.properties.isWhitespace || $0 == "\\"
              }),
              let parts = URLComponents(string:value), let scheme = parts.scheme?.lowercased(),
              ["http","https"].contains(scheme), let host = parts.url?.host?.lowercased(),
              !host.isEmpty, host.utf8.count <= 254 else { return invalid }
        var flags = [String]()
        let destination = host.trimmingCharacters(in:CharacterSet(charactersIn:"."))
        if let sources = SkillSources.bundled {
            if let warning = sources.warning(host:destination,path:parts.percentEncodedPath.removingPercentEncoding ?? "") {
                flags.append(warning)
            }
        } else if Bundle.main.bundleIdentifier == "io.github.mreiffy.mac-file-scanner" {
            flags.append("The list of reported skill sources is unavailable. Check the original source before use.")
        }
        if scheme != "https" { flags.append("The connection uses unencrypted HTTP.") }
        if parts.user != nil || parts.password != nil { flags.append("Text before the @ sign can disguise the destination.") }
        if host.contains(":") || host.range(of:#"^(?:0x[a-f0-9]+|[0-9]+)(?:\.(?:0x[a-f0-9]+|[0-9]+))*$"#,options:.regularExpression) != nil {
            flags.append("The destination uses a numeric address. Verify who controls it.")
        }
        if host.split(separator:".").contains(where: { $0.hasPrefix("xn--") }) ||
            host.unicodeScalars.contains(where:{ !$0.isASCII }) {
            flags.append("This domain uses international characters. Check for lookalike letters.")
        }
        if let port = parts.port, port != (scheme == "https" ? 443 : 80) { flags.append("This link uses a nonstandard port.") }
        if ["bit.ly","tinyurl.com","t.co","is.gd","ow.ly"].contains(destination) {
            flags.append("This shortening service can hide the final destination.")
        }
        return LocalReview(title:host, notes:flags)
    }

    static func extensionManifest(_ data: Data) -> LocalReview {
        let invalid = LocalReview(title:"Couldn’t read this manifest", notes:["Choose a browser extension’s manifest.json file in its unpacked folder."])
        guard data.count <= maxBytes, let manifest = (try? JSONSerialization.jsonObject(with:data)) as? [String:Any],
              let version = manifest["manifest_version"] as? Int, [2,3].contains(version),
              manifest["name"] is String, manifest["version"] is String else { return invalid }
        let permissions = ["permissions","optional_permissions","host_permissions","optional_host_permissions"]
        var grants = Set<String>()
        for key in permissions where manifest[key] != nil {
            guard let list = manifest[key] as? [String] else { return invalid }
            grants.formUnion(list)
        }
        if manifest["content_scripts"] != nil {
            guard let scripts = manifest["content_scripts"] as? [[String:Any]] else { return invalid }
            for script in scripts {
                guard let matches = script["matches"] as? [String] else { return invalid }
                grants.formUnion(matches)
            }
        }
        var flags = [String]()
        if !grants.isDisjoint(with:["<all_urls>","*://*/*","https://*/*","http://*/*","file:///*"]) {
            flags.append("The extension requests broad access to sites or local files.")
        }
        for (key,note) in [("cookies","Read or modify site cookies"), ("history","Read your browsing history"),
                           ("clipboardRead","Read your clipboard"), ("nativeMessaging","Communicate with other installed software"),
                           ("debugger","Inspect browser tabs"), ("proxy","Change your proxy settings"),
                           ("management","Manage other extensions"), ("scripting","Run scripts in permitted sites"),
                           ("webRequest","Observe browser requests"), ("downloads","Manage downloads")] where grants.contains(key) {
            flags.append(note + ".")
        }
        return LocalReview(title:"Requested permissions", notes:flags)
    }

    static func read(_ fd: Int32) -> Data? {
        var before = stat(), after = stat()
        guard fstat(fd,&before) == 0, before.st_mode & S_IFMT == S_IFREG,
              before.st_flags & 0x40000000 == 0, before.st_size > 0, before.st_size <= maxBytes else { return nil }
        var data = Data(count:Int(before.st_size))
        let count = data.withUnsafeMutableBytes { raw in pread(fd,raw.baseAddress,raw.count,0) }
        guard count == before.st_size, fstat(fd,&after) == 0, before.st_size == after.st_size,
              before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec,
              before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec else { return nil }
        return data
    }
}

struct ReviewPanel: View {
    @State private var link = ""
    @State private var result: LocalReview?
    @State private var checking = false
    @State private var mode = 0
    var close: () -> Void
    init(privacy: Bool = false, close: @escaping () -> Void) {
        _mode = State(initialValue:privacy ? 2 : 0)
        self.close = close
    }

    private var linkScope: String {
        if LocalReview.SkillSources.bundled != nil {
            return "Checks the address format and known skill sources. It can miss phishing, new threats and redirects."
        }
        return "Checks the address format only. It can miss phishing, malicious websites and redirects."
    }

    private var policy: String {
        guard let url = Bundle.main.url(forResource:"Privacy",withExtension:"md"),
              let content = try? String(contentsOf:url,encoding:.utf8) else { return "Privacy policy unavailable." }
        return content.replacingOccurrences(of:"## ",with:"").replacingOccurrences(of:"# ",with:"")
    }

    var body: some View {
        VStack(alignment:.leading,spacing:16) {
            HStack {
                Label("Local checks",systemImage:"checkmark.shield").font(.title2.bold())
                Spacer()
                Button("Done", action:close).keyboardShortcut(.cancelAction)
            }
            Picker("Check",selection:Binding(get:{ mode },set:{ mode = $0; result = nil; link = "" })) {
                Text("Web link").tag(0)
                Text("Browser extension").tag(1)
                Text("Privacy").tag(2)
            }.labelsHidden().pickerStyle(.segmented).disabled(checking)
            if mode == 2 {
                ScrollView {
                    Text(policy)
                        .textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading).lineSpacing(3)
                }
                Link("Read the published policy",destination:URL(string:"https://github.com/Mreiffy/mac-scanner/blob/main/docs/privacy.md")!)
            } else {
                if mode == 0 {
                    Text("See where a link points without visiting it. The address stays in this window.").foregroundStyle(.secondary)
                    HStack {
                        TextField("https://example.com",text:Binding(get:{ link },set:{ link = $0; result = nil })).textFieldStyle(.roundedBorder)
                            .onSubmit { result = LocalReview.link(link) }
                        Button("Check link") { result = LocalReview.link(link) }
                            .buttonStyle(.borderedProminent).disabled(link.isEmpty)
                    }
                } else {
                    Text("Review the permissions listed in an unpacked Chrome, Edge or Firefox extension. Include optional permissions when judging whether you trust it.").foregroundStyle(.secondary)
                    Button(checking ? "Reading…" : "Choose manifest.json…") { choose() }
                        .buttonStyle(.borderedProminent).disabled(checking)
                }
                ScrollView {
                    if let review = result {
                        VStack(alignment:.leading,spacing:10) {
                            Text(review.title).font(.headline).textSelection(.enabled)
                            if review.notes.isEmpty { Text("No indicators matched these checks.") }
                            ForEach(review.notes, id:\.self) { note in
                                Label(note,systemImage:"exclamationmark.triangle").fixedSize(horizontal:false,vertical:true)
                            }
                        }.frame(maxWidth:.infinity,alignment:.leading).padding(16)
                            .background(.quaternary,in:RoundedRectangle(cornerRadius:12))
                    }
                }
                Text(mode == 0 ? linkScope :
                        "This checks selected permissions only. A legitimate extension can request them. No extension code is executed.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }.padding(24).frame(width:510,height:420).background(Color(nsColor:.windowBackgroundColor))
            .tint(Color(red:0.14,green:0.39,blue:0.27))
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.resolvesAliases = false
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        result = nil
        checking = true
        DispatchQueue.global(qos:.userInitiated).async {
            let fd = open(url.path,O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            defer { if fd >= 0 { Darwin.close(fd) } }
            let review = (fd >= 0 ? LocalReview.read(fd) : nil).map(LocalReview.extensionManifest) ??
                LocalReview(title:"Couldn’t read this file",notes:["Choose a local manifest.json under 2 MiB."])
            DispatchQueue.main.async { result = review; checking = false }
        }
    }
}
