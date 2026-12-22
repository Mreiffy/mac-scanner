import Darwin
import Foundation

// Feed real Python worker metadata through the same native path as an idle watch.
// No paths, file contents or identifiers are written to stdout.
@main
struct ReviewProbe {
    static func main() throws {
        let data = FileHandle.standardInput.readDataToEndOfFile()
        let entries = try JSONSerialization.jsonObject(with:data)
        let now = Date()
        guard let snapshot = ReviewSnapshot(entries,now:now) else { exit(2) }
        precondition(!snapshot.unchanged(now:now.addingTimeInterval(1800)))
        precondition(!snapshot.unchanged(now:now.addingTimeInterval(-1)))
        let count = CommandLine.arguments.contains("--measure") ? 60 : 1
        let start = clock()
        var same = 0
        for _ in 0..<count where snapshot.unchanged(now:now.addingTimeInterval(60)) { same += 1 }
        let elapsed = Double(clock()-start) / Double(CLOCKS_PER_SEC)
        print("unchanged=\(same) polls=\(count) cpu_seconds=\(elapsed)")
    }
}
