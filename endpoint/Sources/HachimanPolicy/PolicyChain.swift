import Foundation
import HachimanCrypto
import HachimanDomain

/// Signed update chain verification (UPD-001..005). Mirrors
/// cloud/src/services/policy_chain.py; both pass rules/fixtures/policy/chain.json.
public struct ChainError: Error, Sendable, Equatable, CustomStringConvertible {
    public enum Code: String, Sendable {
        case malformed, badSignature = "bad_signature", invalidTransition = "invalid_transition", oldEpoch = "old_epoch"
        case epochGap = "epoch_gap", revokedKey = "revoked_key", invalidManifest = "invalid_manifest"
        case channelMismatch = "channel_mismatch", scopeMismatch = "scope_mismatch", missingTransition = "missing_transition"
        case wrongKey = "wrong_key", conflict, sequenceGap = "sequence_gap", rollback
        case initialDigestMismatch = "initial_digest_mismatch", predecessorMismatch = "predecessor_mismatch"
        case notHead = "not_head", notYetValid = "not_yet_valid", expired, contentDigest = "content_digest"
        case agentVersion = "agent_version"
    }
    public let code: Code
    public init(_ code: Code) { self.code = code }
    public var description: String { "chain error: \(code.rawValue)" }
}

/// Durable high-water mark per channel/scope. Persist atomically with the
/// active bundle; never reset by deleting state (UPD-002).
public struct ChainState: Sendable, Equatable, Codable {
    public let channel: String
    public let scope: String
    public let rootKeys: [String: Data]
    public internal(set) var epoch: Int = 0
    public internal(set) var sequence: Int = 0
    public internal(set) var digest: String?
    public internal(set) var keyID: String?
    public internal(set) var publicKey: Data?
    public internal(set) var initialDigest: String?
    public internal(set) var transitionDigest: String?
    public internal(set) var revoked: Set<String> = []

    public init(channel: String, scope: String, rootKeys: [String: Data]) {
        self.channel = channel
        self.scope = scope
        self.rootKeys = rootKeys
    }

    public func encoded() throws -> Data {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return try enc.encode(self)
    }

    public static func decode(_ data: Data) throws -> ChainState { try JSONDecoder().decode(ChainState.self, from: data) }
}

public struct ActiveBundle: Sendable, Equatable {
    public let epoch: Int
    public let sequence: Int
    public let manifestDigest: String
    public let content: Data
}

public enum ChainVerifier {
    public static let maxSequence = Int(Int32.max)
    public static let maxEnvelopeBytes = 64 * 1024
    public static let maxBundleBytes = 8 * 1024 * 1024
    public static let clockSkewMicros: Int64 = 300 * 1_000_000
    static let manifestType = "hachiman.manifest.v1"
    static let transitionType = "hachiman.epoch_transition.v1"
    static let manifestFields: Set<String> = [
        "type", "channel", "scope", "epoch", "sequence", "predecessor_digest", "issued_at", "expires_at",
        "min_agent_version", "content_digest", "content_size", "key_id",
    ]
    static let transitionFields: Set<String> = [
        "type", "channel", "scope", "previous_epoch", "epoch", "key_id", "public_key", "revoked_key_ids",
        "initial_manifest_digest",
    ]

    struct Envelope {
        let keyID: String
        let payloadBytes: Data
        let signature: Data
        let payload: [String: JSONValue]
        var digest: String { Digests.sha256Hex(payloadBytes) }
    }

    static func parse(_ envelope: Data) throws -> Envelope {
        guard envelope.count <= maxEnvelopeBytes, let env = try? StrictJSON.parse(envelope, maxBytes: maxEnvelopeBytes),
            let o = env.objectValue, Set(o.keys) == ["key_id", "payload", "signature"],
            let keyID = o["key_id"]?.stringValue, validKeyID(keyID),
            let p64 = o["payload"]?.stringValue, let payloadBytes = Data(base64Encoded: p64),
            let s64 = o["signature"]?.stringValue, let sig = Data(base64Encoded: s64), sig.count == 64,
            let payload = (try? StrictJSON.parse(payloadBytes, maxBytes: maxEnvelopeBytes))?.objectValue
        else { throw ChainError(.malformed) }
        return Envelope(keyID: keyID, payloadBytes: payloadBytes, signature: sig, payload: payload)
    }

    static func validKeyID(_ s: String) -> Bool { validToken(s, maxLen: 64) }
    static func validToken(_ s: String, maxLen: Int) -> Bool {
        let u = Array(s.utf8)
        guard (1...maxLen).contains(u.count) else { return false }
        func alnum(_ c: UInt8) -> Bool { (0x61...0x7A).contains(c) || (0x30...0x39).contains(c) }
        return alnum(u[0]) && u.allSatisfy { alnum($0) || $0 == 0x2E || $0 == 0x5F || $0 == 0x2D }
    }
    static func isHex64(_ v: JSONValue?) -> Bool {
        guard let s = v?.stringValue else { return false }
        return s.utf8.count == 64 && s.utf8.allSatisfy(Hex.isLowerHex)
    }
    /// `YYYY-MM-DDTHH:MM:SSZ`, valid calendar date (no fraction for manifests).
    static func manifestTime(_ v: JSONValue?) -> Int64? {
        guard let s = v?.stringValue, s.utf8.count == 20 else { return nil }
        return UTCTimestamp.parseMicros(s)
    }

    static func verify(_ key: Data?, _ env: Envelope) throws {
        guard let key, Signatures.verifyEd25519(publicKey: key, signature: env.signature, message: env.payloadBytes) else {
            throw ChainError(.badSignature)
        }
    }

    static func checkCommon(_ p: [String: JSONValue], _ s: ChainState) throws {
        guard p["channel"]?.stringValue == s.channel else { throw ChainError(.channelMismatch) }
        guard p["scope"]?.stringValue == s.scope else { throw ChainError(.scopeMismatch) }
    }

    /// Verifies one history record and returns the advanced state. Pure.
    public static func apply(_ state: ChainState, envelope: Data) throws -> ChainState {
        let env = try parse(envelope)
        switch env.payload["type"]?.stringValue {
        case transitionType?: return try applyTransition(state, env)
        case manifestType?: return try applyManifest(state, env)
        default: throw ChainError(.malformed)
        }
    }

    static func applyTransition(_ state: ChainState, _ env: Envelope) throws -> ChainState {
        let p = env.payload
        guard Set(p.keys) == transitionFields else { throw ChainError(.invalidTransition) }
        try verify(state.rootKeys[env.keyID], env)
        try checkCommon(p, state)
        guard let epoch = p["epoch"]?.intValue, let prev = p["previous_epoch"]?.intValue, epoch >= 1, epoch <= Int64(maxSequence)
        else { throw ChainError(.invalidTransition) }
        if epoch <= Int64(state.epoch) {
            if epoch == Int64(state.epoch), env.digest == state.transitionDigest { return state }
            throw ChainError(.oldEpoch)
        }
        guard prev == Int64(state.epoch), epoch == Int64(state.epoch + 1) else { throw ChainError(.epochGap) }
        guard let newKey = p["key_id"]?.stringValue, validKeyID(newKey),
            let pub = p["public_key"]?.stringValue.flatMap({ Data(base64Encoded: $0) }), pub.count == 32,
            let revokedList = p["revoked_key_ids"]?.arrayValue,
            isHex64(p["initial_manifest_digest"])
        else { throw ChainError(.invalidTransition) }
        var revoked = state.revoked
        for r in revokedList {
            guard let s = r.stringValue, validKeyID(s) else { throw ChainError(.invalidTransition) }
            revoked.insert(s)
        }
        guard !revoked.contains(newKey) else { throw ChainError(.revokedKey) }
        guard state.rootKeys[newKey] == nil else { throw ChainError(.invalidTransition) }
        var next = state
        next.epoch = Int(epoch)
        next.sequence = 0
        next.digest = nil
        next.keyID = newKey
        next.publicKey = pub
        next.initialDigest = p["initial_manifest_digest"]?.stringValue
        next.transitionDigest = env.digest
        next.revoked = revoked
        return next
    }

    static func validateManifest(_ p: [String: JSONValue]) throws {
        guard Set(p.keys) == manifestFields,
            let epoch = p["epoch"]?.intValue, (1...Int64(maxSequence)).contains(epoch),
            let seq = p["sequence"]?.intValue, (1...Int64(maxSequence)).contains(seq),
            let issued = manifestTime(p["issued_at"]), let expires = manifestTime(p["expires_at"]), issued < expires,
            let mv = p["min_agent_version"]?.stringValue, SemVer(mv) != nil,
            isHex64(p["content_digest"]),
            let size = p["content_size"]?.intValue, size > 0, size <= Int64(maxBundleBytes)
        else { throw ChainError(.invalidManifest) }
        let pred = p["predecessor_digest"]
        let predIsNull = pred?.isNull ?? false
        guard predIsNull || isHex64(pred) else { throw ChainError(.invalidManifest) }
        guard (seq == 1) == predIsNull else { throw ChainError(.invalidManifest) }
    }

    static func applyManifest(_ state: ChainState, _ env: Envelope) throws -> ChainState {
        let p = env.payload
        try validateManifest(p)
        try checkCommon(p, state)
        let epoch = Int(p["epoch"]!.intValue!)
        if epoch < state.epoch { throw ChainError(.oldEpoch) }
        guard epoch == state.epoch, state.publicKey != nil else { throw ChainError(.missingTransition) }
        guard env.keyID == state.keyID, p["key_id"]?.stringValue == state.keyID, !state.revoked.contains(env.keyID) else {
            throw ChainError(.wrongKey)
        }
        try verify(state.publicKey, env)
        let seq = Int(p["sequence"]!.intValue!)
        let digest = env.digest
        if seq == state.sequence {
            if digest == state.digest { return state }
            throw ChainError(.conflict)
        }
        guard seq == state.sequence + 1 else { throw ChainError(seq > state.sequence ? .sequenceGap : .rollback) }
        if seq == 1 {
            guard digest == state.initialDigest else { throw ChainError(.initialDigestMismatch) }
        } else {
            guard p["predecessor_digest"]?.stringValue == state.digest else { throw ChainError(.predecessorMismatch) }
        }
        var next = state
        next.sequence = seq
        next.digest = digest
        return next
    }

    /// Activates only the verified head manifest's bundle (UPD-003a).
    public static func activate(_ state: ChainState, envelope: Data, content: Data, nowMicros: Int64, agentVersion: String) throws
        -> ActiveBundle
    {
        let env = try parse(envelope)
        let p = env.payload
        guard p["type"]?.stringValue == manifestType, env.digest == state.digest, p["epoch"]?.intValue == Int64(state.epoch) else {
            throw ChainError(.notHead)
        }
        try validateManifest(p)
        let issued = manifestTime(p["issued_at"])!
        let expires = manifestTime(p["expires_at"])!
        if nowMicros + clockSkewMicros < issued { throw ChainError(.notYetValid) }
        if nowMicros > expires { throw ChainError(.expired) }
        guard Int64(content.count) == p["content_size"]?.intValue, Digests.sha256Hex(content) == p["content_digest"]?.stringValue
        else { throw ChainError(.contentDigest) }
        guard let have = SemVer(agentVersion), let need = SemVer(p["min_agent_version"]!.stringValue!), have >= need else {
            throw ChainError(.agentVersion)
        }
        return ActiveBundle(epoch: state.epoch, sequence: state.sequence, manifestDigest: env.digest, content: content)
    }
}

public struct SemVer: Comparable, Sendable {
    public let major: Int, minor: Int, patch: Int
    public init?(_ s: String) {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }
        var nums: [Int] = []
        for p in parts {
            let u = Array(p.utf8)
            guard (1...6).contains(u.count), u.allSatisfy({ (0x30...0x39).contains($0) }), !(u.count > 1 && u[0] == 0x30),
                let n = Int(p)
            else { return nil }
            nums.append(n)
        }
        (major, minor, patch) = (nums[0], nums[1], nums[2])
    }
    public static func < (a: SemVer, b: SemVer) -> Bool { (a.major, a.minor, a.patch) < (b.major, b.minor, b.patch) }
}
