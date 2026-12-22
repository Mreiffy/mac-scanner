import Foundation
import CryptoKit

// threat.cafe key tc-ed25519-2026-02. A new publisher key requires a reviewed
// app update. Neither the feed nor the local cache can supply a key to trust.
let limit = 8 * 1024 * 1024 + 64
let input = FileHandle.standardInput
var message = Data()
while message.count <= limit {
    let chunk = input.readData(ofLength: min(65536, limit + 1 - message.count))
    if chunk.isEmpty { break }
    message.append(chunk)
}
guard message.count > 64, message.count <= limit,
      let raw = Data(base64Encoded:"lKDffC+pQcsaU6HdtN9WWGb4cN6i05RKMLGNz0pUVFc="),
      let key = try? Curve25519.Signing.PublicKey(rawRepresentation:raw),
      key.isValidSignature(message.prefix(64), for:message.dropFirst(64)) else { exit(1) }
