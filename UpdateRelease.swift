import Foundation
import Security
import CryptoKit

enum UpdateError: LocalizedError {
    case unavailable, invalid, wrongMac, untrusted, download, rateLimited
    var errorDescription: String? {
        switch self {
        case .unavailable: return "No public Mac Scanner release is available yet."
        case .rateLimited: return "GitHub temporarily limited update requests. Try again in an hour."
        case .invalid: return "The release information couldn’t be verified. No update was installed."
        case .wrongMac: return "This release has no verified disk image for this Mac."
        case .untrusted: return "Automatic installation requires a notarized Mac Scanner release from the same Developer ID team. Local builds must be updated manually."
        case .download: return "The update could not be downloaded and verified. Check your connection and try again."
        }
    }
}

struct UpdateRelease: Equatable {
    #if arch(arm64)
    static let arch = "arm64"
    #else
    static let arch = "x86_64"
    #endif
    static let latest = URL(string:"https://api.github.com/repos/Mreiffy/mac-scanner/releases/latest")!
    static let page = URL(string:"https://github.com/Mreiffy/mac-scanner/releases")!
    let version: String
    let size: Int
    let digest: String
    var image: URL {
        URL(string:"https://github.com/Mreiffy/mac-scanner/releases/download/v\(version)/Mac-Scanner-\(version)-\(Self.arch).dmg")!
    }

    private static func parts(_ value: String) throws -> [Int] {
        let parts = value.split(separator:".",omittingEmptySubsequences:false)
        guard parts.count == 3 else { throw UpdateError.invalid }
        return try parts.map {
            guard $0.count <= 8, let n = Int($0), n >= 0, String(n) == $0 else { throw UpdateError.invalid }
            return n
        }
    }

    static func parse(_ data: Data, installed: String) throws -> UpdateRelease? {
        struct Asset: Decodable {
            let name: String
            let size: Int
            let digest: String?
            let state: String
        }
        struct Release: Decodable {
            let tag_name: String
            let draft, prerelease: Bool
            let assets: [Asset]
        }
        guard data.count <= 1_048_576,
              let release = try? JSONDecoder().decode(Release.self,from:data),
              !release.draft, !release.prerelease, release.tag_name.first == "v" else { throw UpdateError.invalid }
        let version = String(release.tag_name.dropFirst())
        guard try parts(installed).lexicographicallyPrecedes(parts(version)) else { return nil }
        let matches = release.assets.filter { $0.name == "Mac-Scanner-\(version)-\(arch).dmg" }
        guard matches.count == 1, let asset = matches.first, asset.state == "uploaded",
              let digest = asset.digest, digest.hasPrefix("sha256:") else { throw UpdateError.wrongMac }
        return try UpdateRelease(version:version,size:asset.size,digest:String(digest.dropFirst(7)),installed:installed)
    }

    init(version: String, size: Int, digest: String, installed: String) throws {
        guard try Self.parts(installed).lexicographicallyPrecedes(Self.parts(version)),
              size > 0, size <= 512 * 1024 * 1024, digest.utf8.count == 64,
              digest.allSatisfy({ "0123456789abcdef".contains($0) }) else { throw UpdateError.invalid }
        self.version = version
        self.size = size
        self.digest = digest
    }

    func verifyDigest(_ file: URL) throws {
        let handle = try FileHandle(forReadingFrom:file)
        defer { try? handle.close() }
        var hash = SHA256()
        var bytes = 0
        while let block = try handle.read(upToCount:1_048_576), !block.isEmpty {
            bytes += block.count
            guard bytes <= size else { throw UpdateError.download }
            hash.update(data:block)
        }
        guard bytes == size, hash.finalize().map({ String(format:"%02x",$0) }).joined() == digest
        else { throw UpdateError.download }
    }

    // The running code supplies the publisher boundary, never the release feed.
    static let developerID = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"

    static func publisher(notarized: Bool = false) throws -> String {
        var code: SecCode?
        var snapshot: SecStaticCode?
        var attributes: CFDictionary?
        var requirement: SecRequirement?
        let policy = developerID + (notarized ? " and notarized" : "")
        guard SecRequirementCreateWithString(policy as CFString, [], &requirement) == errSecSuccess,
              let required = requirement,
              SecCodeCopySelf([], &code) == errSecSuccess, let current = code,
              SecCodeCheckValidity(current, [], required) == errSecSuccess,
              SecCodeCopyStaticCode(current,[],&snapshot) == errSecSuccess, let signed = snapshot,
              SecCodeCopySigningInformation(signed,SecCSFlags(rawValue:kSecCSSigningInformation),&attributes) == errSecSuccess,
              let details = attributes as? [String:Any],
              let team = details[kSecCodeInfoTeamIdentifier as String] as? String,
              team.utf8.count == 10, team.allSatisfy({ "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".contains($0) })
        else { throw UpdateError.untrusted }
        return team
    }

    static func allowsRedirect(_ url: URL) -> Bool {
        url.scheme == "https" && url.user == nil && url.password == nil && url.port == nil &&
        ["release-assets.githubusercontent.com","objects.githubusercontent.com"].contains(url.host ?? "")
    }

    static func canReplace(_ url: URL) -> Bool {
        let fm = FileManager.default
        let parent = url.deletingLastPathComponent()
        let folders = fm.urls(for:.applicationDirectory,in:[.localDomainMask,.userDomainMask])
        return url.lastPathComponent == "Mac Scanner.app" &&
            url.resolvingSymlinksInPath().path == url.standardizedFileURL.path &&
            folders.contains(where:{ $0.standardizedFileURL.path == parent.standardizedFileURL.path }) &&
            fm.isWritableFile(atPath:parent.path) && fm.isWritableFile(atPath:url.path)
    }

    static func permitsInstall(on team: String?, consent: String?, daily: Bool) -> Bool {
        guard let team = team, !team.isEmpty else { return false }
        return daily && consent == team
    }

    static func metadataError(_ response: HTTPURLResponse) -> UpdateError? {
        if response.statusCode == 404 { return .unavailable }
        if response.statusCode == 429 || (response.statusCode == 403 &&
            (response.value(forHTTPHeaderField:"X-RateLimit-Remaining") == "0" ||
             response.value(forHTTPHeaderField:"Retry-After") != nil)) { return .rateLimited }
        return response.statusCode == 200 ? nil : .download
    }
}

// One private request per instance. The delegate queue serializes completion,
// file handoff and any failure, including a rejected redirect or exceeded limit.
final class ReleaseTransfer: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
    private let limit: Int
    private let metadata: Bool
    private let receive: (Result<URL,Error>) -> Void
    private var delivered = false

    init(release: UpdateRelease? = nil, receive: @escaping (Result<URL,Error>) -> Void) {
        self.limit = release?.size ?? 1_048_576
        self.metadata = release == nil
        self.receive = receive
        super.init()
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForResource = metadata ? 30 : 600
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.httpAdditionalHeaders = ["User-Agent":"Mac-Scanner-Updates/1"]
        let session = URLSession(configuration:config,delegate:self,delegateQueue:nil)
        session.downloadTask(with:release?.image ?? UpdateRelease.latest).resume()
        session.finishTasksAndInvalidate()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        guard !metadata, let url = request.url, UpdateRelease.allowsRedirect(url) else {
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didWriteData bytesWritten: Int64,
                    totalBytesWritten: Int64, totalBytesExpectedToWrite: Int64) {
        if totalBytesWritten > Int64(limit) || totalBytesExpectedToWrite > Int64(limit) { downloadTask.cancel() }
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL) {
        delivered = true
        let status = (downloadTask.response as? HTTPURLResponse)?.statusCode
        if metadata, let response = downloadTask.response as? HTTPURLResponse,
           let error = UpdateRelease.metadataError(response) { receive(.failure(error)); return }
        guard status == 200, let size = try? location.resourceValues(forKeys:[.fileSizeKey]).fileSize,
              size > 0, size <= limit, metadata || size == limit else { receive(.failure(UpdateError.download)); return }
        receive(.success(location))
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if !delivered { receive(.failure(UpdateError.download)) }
    }
}
