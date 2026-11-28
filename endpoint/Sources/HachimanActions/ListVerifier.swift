import Foundation
import HachimanCrypto
import HachimanDomain

/// A verified content-list manifest (ad-blocking rules) from the console.
public struct VerifiedListManifest: Sendable, Equatable {
    public struct Chunk: Sendable, Equatable {
        public let sha256: String
        public let size: Int
    }
    public let id: String
    public let name: String
    public let version: Int64
    public let size: Int
    public let ruleCount: Int
    public let chunks: [Chunk]
}

/// Verifies console-signed lists with the same pinned action key as commands. The
/// payload types differ (`hachiman.list`, `hachiman.threat_page`), so a list can never
/// be accepted as a command or a policy, or the reverse.
public struct ListVerifier: Sendable {
    public static let maxEnvelopeBytes = 512 * 1024
    public static let maxListBytes = 8 << 20
    public static let maxChunks = 64
    public static let maxPageHosts = 5000

    public let pin: PinnedActionKey
    public let deviceID: String

    public init(pin: PinnedActionKey, deviceID: String) {
        self.pin = pin
        self.deviceID = deviceID
    }

    func open(_ envelope: Data) throws -> [String: JSONValue] {
        guard envelope.count <= Self.maxEnvelopeBytes, let env = (try? StrictJSON.parse(envelope, maxBytes: Self.maxEnvelopeBytes))?.objectValue,
            Set(env.keys) == ["key_id", "payload", "signature"], let keyID = env["key_id"]?.stringValue,
            let p64 = env["payload"]?.stringValue, let s64 = env["signature"]?.stringValue
        else { throw CommandRejection.malformed }
        guard keyID == pin.keyID else { throw CommandRejection.unknownKey }
        guard let payload = Data(base64Encoded: p64), !payload.isEmpty, let sig = Data(base64Encoded: s64), sig.count == 64 else {
            throw CommandRejection.malformed
        }
        guard Signatures.verifyEd25519(publicKey: pin.publicKey, signature: sig, message: payload) else { throw CommandRejection.badSignature }
        guard let p = (try? StrictJSON.parse(payload, maxBytes: Self.maxEnvelopeBytes))?.objectValue else { throw CommandRejection.malformed }
        guard p["deployment_id"]?.stringValue == pin.deploymentID else { throw CommandRejection.wrongDeployment }
        return p
    }

    static func isHex64(_ s: String) -> Bool { s.utf8.count == 64 && s.utf8.allSatisfy(Hex.isLowerHex) }

    /// `installedVersion`: the version this device already runs; anything not newer is refused (no rollback or replay).
    public func verifyManifest(_ envelope: Data, name: String, installedVersion: Int64?) throws -> VerifiedListManifest {
        let p = try open(envelope)
        guard Set(p.keys) == ["v", "type", "deployment_id", "id", "name", "version", "size", "rule_count", "chunks", "issued_at"],
            p["v"]?.intValue == 1, p["type"]?.stringValue == "hachiman.list", p["name"]?.stringValue == name,
            let id = p["id"]?.stringValue, id.utf8.count == 36,
            let version = p["version"]?.intValue, version >= 1,
            let size = p["size"]?.intValue, (1...Int64(Self.maxListBytes)).contains(size),
            let rules = p["rule_count"]?.intValue, (1...150_000).contains(rules),
            let list = p["chunks"]?.arrayValue, (1...Self.maxChunks).contains(list.count),
            p["issued_at"]?.stringValue.flatMap(UTCTimestamp.parseMicros) != nil
        else { throw CommandRejection.malformed }
        var chunks: [VerifiedListManifest.Chunk] = []
        for c in list {
            guard let o = c.objectValue, Set(o.keys) == ["sha256", "size"], let h = o["sha256"]?.stringValue, Self.isHex64(h),
                let s = o["size"]?.intValue, (1...Int64(Self.maxListBytes)).contains(s)
            else { throw CommandRejection.malformed }
            chunks.append(.init(sha256: h, size: Int(s)))
        }
        guard chunks.reduce(0, { $0 + $1.size }) == Int(size) else { throw CommandRejection.malformed }
        if let installedVersion, version <= installedVersion { throw CommandRejection.replayed }
        return VerifiedListManifest(id: id, name: name, version: version, size: Int(size), ruleCount: Int(rules), chunks: chunks)
    }

    /// Joins downloaded chunks, checking each against the signed manifest.
    public static func assemble(_ parts: [Data], manifest: VerifiedListManifest) throws -> Data {
        guard parts.count == manifest.chunks.count else { throw CommandRejection.malformed }
        var out = Data(capacity: manifest.size)
        for (part, c) in zip(parts, manifest.chunks) {
            guard part.count == c.size, Digests.sha256Hex(part) == c.sha256 else { throw CommandRejection.badSignature }
            out.append(part)
        }
        return out
    }

    /// One page of malicious hosts. `after` must be the cursor this device asked for.
    public func verifyThreatPage(_ envelope: Data, after: String, nowMicros: Int64) throws -> (hosts: [String], next: String?) {
        try verifyPage(envelope, type: "hachiman.threat_page", itemsKey: "hosts", after: after, nowMicros: nowMicros)
    }

    /// One page of known-malware SHA-256s (lowercase hex only).
    public func verifyHashPage(_ envelope: Data, after: String, nowMicros: Int64) throws -> (hashes: [String], next: String?) {
        let page = try verifyPage(envelope, type: "hachiman.malware_page", itemsKey: "hashes", after: after, nowMicros: nowMicros, maxItems: 5000)
        guard page.hosts.allSatisfy(Self.isHex64) else { throw CommandRejection.malformed }
        return (page.hosts, page.next)
    }

    func verifyPage(_ envelope: Data, type: String, itemsKey: String, after: String, nowMicros: Int64, maxItems: Int = ListVerifier.maxPageHosts) throws
        -> (hosts: [String], next: String?)
    {
        let p = try open(envelope)
        guard Set(p.keys) == ["v", "type", "deployment_id", "device_id", "after", itemsKey, "next", "issued_at", "not_after"],
            p["v"]?.intValue == 1, p["type"]?.stringValue == type,
            let list = p[itemsKey]?.arrayValue, list.count <= maxItems,
            let issued = p["issued_at"]?.stringValue.flatMap(UTCTimestamp.parseMicros),
            let notAfter = p["not_after"]?.stringValue.flatMap(UTCTimestamp.parseMicros)
        else { throw CommandRejection.malformed }
        guard p["device_id"]?.stringValue == deviceID else { throw CommandRejection.wrongDevice }
        guard p["after"]?.stringValue == after else { throw CommandRejection.replayed }
        guard issued <= nowMicros + CommandVerifier.clockSkewMicros else { throw CommandRejection.notYetValid }
        guard nowMicros <= notAfter else { throw CommandRejection.expired }
        let hosts = list.compactMap(\.stringValue)
        guard hosts.count == list.count else { throw CommandRejection.malformed }
        let next: String?
        switch p["next"] {
        case .string(let s)?: guard s > after, s == hosts.last else { throw CommandRejection.malformed }; next = s
        case .null?: next = nil
        default: throw CommandRejection.malformed
        }
        return (hosts, next)
    }
}
