import Foundation
import HachimanDomain

/// The trust anchor for published threat data, bundled in the signed app
/// (REQ-UPD-001). Only root public keys live here; the root signs the operational
/// key that signs each daily manifest. Transport (GitHub Releases) is untrusted.
public struct IntelTrust: Sendable, Equatable {
    public let channel: String
    public let scope: String
    public let rootKeys: [String: Data]
    public let baseURL: URL?

    public init(channel: String, scope: String, rootKeys: [String: Data], baseURL: URL?) {
        self.channel = channel
        self.scope = scope
        self.rootKeys = rootKeys
        self.baseURL = baseURL
    }

    public var initialState: ChainState { ChainState(channel: channel, scope: scope, rootKeys: rootKeys) }

    /// Returns nil when no root key has been provisioned yet (channel not configured).
    public static func load(_ data: Data) throws -> IntelTrust? {
        guard let o = (try? StrictJSON.parse(data, maxBytes: 16_384))?.objectValue,
            Set(o.keys) == ["channel", "scope", "root_keys", "base_url"],
            let channel = o["channel"]?.stringValue, ChainVerifier.validToken(channel, maxLen: 64),
            let scope = o["scope"]?.stringValue, ChainVerifier.validToken(scope, maxLen: 64),
            let keys = o["root_keys"]?.objectValue, keys.count <= 8
        else { throw ChainError(.malformed) }
        var roots: [String: Data] = [:]
        for (id, v) in keys {
            guard ChainVerifier.validKeyID(id), let k = v.stringValue.flatMap({ Data(base64Encoded: $0) }), k.count == 32 else {
                throw ChainError(.malformed)
            }
            roots[id] = k
        }
        var base: URL?
        if let s = o["base_url"]?.stringValue {
            guard let u = URL(string: s), u.scheme == "https", u.host != nil, s.hasSuffix("/") else { throw ChainError(.malformed) }
            base = u
        } else if o["base_url"]?.isNull != true {
            throw ChainError(.malformed)
        }
        guard !roots.isEmpty, base != nil else { return nil }
        return IntelTrust(channel: channel, scope: scope, rootKeys: roots, baseURL: base)
    }
}

/// Applies a published history (one signed envelope per line, oldest first) on
/// top of the device's persisted chain state, then activates the head manifest's
/// content. Pure; the caller persists the returned state only on success.
public enum IntelSync {
    public static let historyFile = "history.jsonl"
    public static let contentFile = "iocs.json"
    public static let maxHistoryBytes = 4 << 20
    public static let maxRecords = 20_000

    public static func update(_ state: ChainState, history: Data, content: Data, nowMicros: Int64, agentVersion: String) throws
        -> (state: ChainState, bundle: ActiveBundle)
    {
        guard !history.isEmpty, history.count <= maxHistoryBytes, content.count <= ChainVerifier.maxBundleBytes else {
            throw ChainError(.malformed)
        }
        let lines = history.split(separator: UInt8(ascii: "\n"), omittingEmptySubsequences: true).map { Data($0) }
        guard !lines.isEmpty, lines.count <= maxRecords else { throw ChainError(.malformed) }
        var next = state
        var head: Data?
        for line in lines {
            let env = try ChainVerifier.parse(line)
            do {
                next = try ChainVerifier.apply(next, envelope: line)
            } catch let e as ChainError where e.code == .rollback || e.code == .oldEpoch {
                continue  // a record this device already moved past
            }
            if env.payload["type"]?.stringValue == ChainVerifier.manifestType { head = line }
        }
        // The last manifest that advanced (or confirmed) the state must be the current head.
        guard let head else { throw ChainError(.notHead) }
        let bundle = try ChainVerifier.activate(next, envelope: head, content: content, nowMicros: nowMicros, agentVersion: agentVersion)
        return (next, bundle)
    }
}
