import Foundation
import HachimanCrypto
import HachimanDomain

public enum ShellInput: Sendable, Equatable {
    case data(Data)
    case resize(cols: UInt16, rows: UInt16)
}

/// Verifies console-signed live-shell input: this device, this session, and the
/// exact next sequence number. Anything else is refused, so database access
/// without the signing key can't type into a session or replay keystrokes.
public struct ShellInputVerifier: Sendable {
    static let keys: Set<String> = ["v", "type", "session_id", "device_id", "seq", "kind", "data", "cols", "rows", "issued_at"]
    public let pin: PinnedActionKey
    public let deviceID: String
    public let sessionID: String

    public init(pin: PinnedActionKey, deviceID: String, sessionID: String) {
        self.pin = pin
        self.deviceID = deviceID
        self.sessionID = sessionID
    }

    public func verify(envelope: Data, expectedSeq: Int64) throws -> ShellInput {
        guard envelope.count <= 16 * 1024, let env = (try? StrictJSON.parse(envelope, maxBytes: 16 * 1024))?.objectValue,
            Set(env.keys) == ["key_id", "payload", "signature"], let keyID = env["key_id"]?.stringValue,
            let payload = env["payload"]?.stringValue.flatMap({ Data(base64Encoded: $0) }),
            let sig = env["signature"]?.stringValue.flatMap({ Data(base64Encoded: $0) }), sig.count == 64
        else { throw CommandRejection.malformed }
        guard keyID == pin.keyID else { throw CommandRejection.unknownKey }
        guard Signatures.verifyEd25519(publicKey: pin.publicKey, signature: sig, message: payload) else { throw CommandRejection.badSignature }
        guard let p = (try? StrictJSON.parse(payload, maxBytes: 16 * 1024))?.objectValue, Set(p.keys) == Self.keys,
            p["v"]?.intValue == 1, p["type"]?.stringValue == "hachiman.shell.input",
            let sid = p["session_id"]?.stringValue, let dev = p["device_id"]?.stringValue,
            let seq = p["seq"]?.intValue, let kind = p["kind"]?.stringValue
        else { throw CommandRejection.malformed }
        guard dev == deviceID else { throw CommandRejection.wrongDevice }
        guard sid == sessionID else { throw CommandRejection.wrongSession }
        guard seq == expectedSeq else { throw CommandRejection.outOfOrder }
        switch kind {
        case "data":
            guard let d = p["data"]?.stringValue.flatMap({ Data(base64Encoded: $0) }), d.count <= 4096 else { throw CommandRejection.malformed }
            return .data(d)
        case "resize":
            guard let c = p["cols"]?.intValue, let r = p["rows"]?.intValue, (10...500).contains(c), (5...300).contains(r) else {
                throw CommandRejection.malformed
            }
            return .resize(cols: UInt16(c), rows: UInt16(r))
        default:
            throw CommandRejection.malformed
        }
    }
}
