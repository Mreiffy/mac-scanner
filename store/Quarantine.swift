import Foundation
import Darwin

struct HeldFile: Codable, Identifiable {
    let id: UUID
    let original: URL
    let identity: FileStamp
    let parent: FileStamp
    let signature: String
}

struct Quarantine {
    let directory: URL
    private let fm = FileManager.default

    init(state: URL) {
        directory = state.appendingPathComponent("Quarantine",isDirectory:true)
    }

    private func entry(_ id: UUID) -> URL {
        directory.appendingPathComponent(id.uuidString,isDirectory:true)
    }

    func list() throws -> [HeldFile] {
        try fm.createDirectory(at:directory,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        var result = [HeldFile]()
        for url in try fm.contentsOfDirectory(at:directory, includingPropertiesForKeys:[]) {
            guard let id = UUID(uuidString:url.lastPathComponent) else { continue }
            let record = try JSONDecoder().decode(HeldFile.self,from:Data(contentsOf:url.appendingPathComponent("record.json")))
            guard record.id == id, record.original.isFileURL,
                  !["",".","..","/"].contains(record.original.lastPathComponent) else {
                throw ScanFailure("A quarantine record is unreadable. Keep app data in place.")
            }
            var st = stat()
            if lstat(url.appendingPathComponent("payload").path,&st) == 0 {
                guard record.identity.sameFile(st), st.st_mode & S_IFMT == S_IFREG else {
                    throw ScanFailure("Quarantine content changed. Keep app data in place.")
                }
                result.append(record)
            } else if errno != ENOENT { throw ScanFailure("Couldn’t read quarantine data.") }
        }
        return result.sorted { $0.original.lastPathComponent < $1.original.lastPathComponent }
    }

    func hold(_ item: ScanNote) throws {
        guard let identity = item.identity, let parent = item.parent else {
            throw ScanFailure("Scan the containing folder again before moving this file.")
        }
        let record = HeldFile(id:UUID(), original:item.url, identity:identity, parent:parent, signature:item.title)
        let location = entry(record.id)
        try fm.createDirectory(at:location,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        let metadata = location.appendingPathComponent("record.json")
        try JSONEncoder().encode(record).write(to:metadata,options:.atomic)
        do {
            try transfer(record,restore:false)
        } catch {
            // A failed post-move validation must never destroy an item.
            var st = stat()
            if lstat(location.appendingPathComponent("payload").path,&st) != 0 && errno == ENOENT {
                try? fm.removeItem(at:metadata)
                _ = rmdir(location.path)
            }
            throw error
        }
    }

    func restore(_ item: HeldFile, into folder: URL) throws {
        guard folder.standardizedFileURL.path == item.original.deletingLastPathComponent().standardizedFileURL.path else {
            throw ScanFailure("Choose the original containing folder. The file stayed in quarantine.")
        }
        try transfer(item,restore:true)
        try? fm.removeItem(at:entry(item.id).appendingPathComponent("record.json"))
        _ = rmdir(entry(item.id).path)
    }

    private func transfer(_ item: HeldFile, restore: Bool) throws {
        let parent = open(item.original.deletingLastPathComponent().path,O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parent >= 0 else { throw ScanFailure("No access to the original folder. Select that folder and try again.") }
        defer { close(parent) }
        let vault = open(entry(item.id).path,O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard vault >= 0 else { throw ScanFailure("Cannot open quarantine.") }
        defer { close(vault) }
        let (source,name,dest,target) = restore ?
            (vault,"payload",parent,item.original.lastPathComponent) :
            (parent,item.original.lastPathComponent,vault,"payload")
        let fd = openat(source,name,O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { throw ScanFailure("The original is missing or inaccessible.") }
        defer { close(fd) }
        var dir = stat(), info = stat()
        guard fstat(parent,&dir) == 0, item.parent.sameFile(dir),
              fstat(fd,&info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1,
              item.identity.sameFile(info), info.st_size == item.identity.size,
              restore || item.identity == FileStamp(info) else {
            throw ScanFailure("The file or folder changed. Nothing was moved.")
        }
        guard renameatx_np(source,name,dest,target,UInt32(RENAME_EXCL)) == 0 else {
            if errno == EEXIST { throw ScanFailure("A file already exists there. It was left untouched.") }
            throw ScanFailure("Couldn’t move this file. Select its containing folder on the startup disk and check write access.")
        }
        var moved = stat()
        guard fstatat(dest,target,&moved,AT_SYMLINK_NOFOLLOW) == 0, item.identity.sameFile(moved), moved.st_nlink == 1 else {
            _ = renameatx_np(dest,target,source,name,UInt32(RENAME_EXCL))
            throw ScanFailure("The file changed during the move. Check both locations before continuing.")
        }
        // Never restore elevated permission bits. Keep quarantined bytes private and non-executable.
        if fchmod(fd,restore ? item.identity.mode & 0o777 : 0o600) != 0 {
            if renameatx_np(dest,target,source,name,UInt32(RENAME_EXCL)) == 0 {
                throw ScanFailure("Couldn’t set file permissions. The move was reversed.")
            }
            throw ScanFailure("The move completed but permissions could not be set. Review both locations.")
        }
    }
}
