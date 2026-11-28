import Foundation
import HachimanActions
import HachimanCrypto
import HachimanDomain
import HachimanIPC
import HachimanStore
import HachimanSync

public enum FleetError: Error, Sendable, Equatable {
    case invalidBaseURL, notConfigured, alreadyEnrolled, notEnrolled, invalidToken, tokenRejected, credentialRejected, paused
    case http(Int), malformedResponse, network
}

public struct FleetStatus: Sendable, Equatable, CustomStringConvertible {
    public var baseURL: String?
    public var enrolled: Bool
    public var deviceID: String?
    public var paused: Bool
    public var lastHeartbeatMicros: Int64?
    public var lastUploadMicros: Int64?
    public var lastError: String?
    public var description: String { "FleetStatus(enrolled: \(enrolled), device: \(deviceID ?? "-"), paused: \(paused))" }
}

/// The daemon's optional link to the fleet console (REQ-CLD-012/019). It
/// holds the only device credential, in a 0600 file, and never exposes it over
/// IPC, in logs or in status. Local detection never depends on this link (REQ-ARC-004).
public actor FleetLink {
    let store: LocalStore
    let credentials: any CredentialStore
    let transportFactory: @Sendable (String) -> any HTTPTransport
    let agentVersion: String
    let osVersion: String
    let retry = RetryPolicy()
    var lastHeartbeat: Int64?
    /// One transport per console host: URLSession retains its delegate until
    /// invalidated, so building one per request would leak in a long-lived daemon.
    var cachedTransport: (host: String, transport: any HTTPTransport)?
    var lastUpload: Int64?
    var lastError: String?
    static let batchSize = 8  // Free-profile cap; the server enforces its own

    public init(store: LocalStore, credentials: any CredentialStore, transportFactory: @escaping @Sendable (String) -> any HTTPTransport,
                agentVersion: String, osVersion: String) {
        self.store = store
        self.credentials = credentials
        self.transportFactory = transportFactory
        self.agentVersion = agentVersion
        self.osVersion = osVersion
    }

    public func status() -> FleetStatus {
        let stored = try? credentials.load()
        return FleetStatus(baseURL: try? store.setting("fleet.base_url"), enrolled: stored != nil, deviceID: stored?.deviceID,
                           paused: (try? store.setting("fleet.paused")) == "1", lastHeartbeatMicros: lastHeartbeat,
                           lastUploadMicros: lastUpload, lastError: lastError)
    }

    public func configure(baseURL: String) throws {
        guard let url = try? ConsoleURL.parse(baseURL) else { throw FleetError.invalidBaseURL }
        let current = try? store.setting("fleet.base_url")
        if (try? credentials.load()) != nil, current != url.absoluteString {
            throw FleetError.alreadyEnrolled  // a credential is never sent to a different host
        }
        try store.setSetting("fleet.base_url", url.absoluteString)
    }

    func api() throws -> APIClient {
        guard let s = try store.setting("fleet.base_url"), let url = try? ConsoleURL.parse(s), let host = url.host else {
            throw FleetError.notConfigured
        }
        let transport: any HTTPTransport
        if let c = cachedTransport, c.host == host {
            transport = c.transport
        } else {
            transport = transportFactory(host)
            cachedTransport = (host, transport)
        }
        return try APIClient(baseURL: url, transport: transport)
    }

    static func tokenWellFormed(_ t: String) -> Bool {
        guard t.hasPrefix("hme_") else { return false }
        let body = t.utf8.dropFirst(4)
        return body.count == 43 && body.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || $0 == 0x2D || $0 == 0x5F }
    }

    public func enrol(token: String) async throws {
        let token = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.tokenWellFormed(token) else { throw FleetError.invalidToken }
        guard (try? credentials.load()) == nil else { throw FleetError.alreadyEnrolled }
        let client = try api()
        let resp: HTTPResponse
        do {
            resp = try await client.post("/api/v1/devices/enrol", body: [
                "token": .string(token), "platform": "macos", "os_version": .string(osVersion), "agent_version": .string(agentVersion),
            ], credential: nil)
        } catch { throw FleetError.network }
        switch resp.status {
        case 201: break
        case 401: throw FleetError.tokenRejected
        default: throw FleetError.http(resp.status)
        }
        guard let o = try? StrictJSON.parse(resp.body, maxBytes: 16_384), let id = o["device_id"]?.stringValue, id.utf8.count == 36,
            let cred = o["credential"]?.stringValue
        else { throw FleetError.malformedResponse }
        do { try credentials.save(Credential(token: cred), deviceID: id) } catch { throw FleetError.malformedResponse }
        try store.setSetting("fleet.paused", nil)
    }

    public func unenrol() async throws {
        // Best effort: tell the console this is a deliberate local unenrolment (it revokes the
        // credential and records it), so it isn't mistaken for an agent that went silent.
        if let (client, cred) = try? authorised() {
            _ = try? await client.post("/api/v1/device/unenrol", body: ["reason": "local_admin"], credential: cred)
        }
        try credentials.remove()
        try store.setSetting("fleet.paused", nil)
        try store.setSetting(Self.pinKey, nil)
    }

    // MARK: Response actions

    static let pinKey = "fleet.action_pin"

    public var consoleHost: String? { (try? store.setting("fleet.base_url")).flatMap { try? ConsoleURL.parse($0) }?.host }
    public var enrolledDeviceID: String? { (try? credentials.load())?.deviceID }

    /// The console's action-signing key, pinned on first successful fetch over the
    /// authenticated channel. Never replaced automatically; unenrolling forgets it.
    public func actionPin() throws -> PinnedActionKey? {
        guard let s = try store.setting(Self.pinKey) else { return nil }
        return try? JSONDecoder().decode(PinnedActionKey.self, from: Data(s.utf8))
    }

    public func ensureActionPin() async throws -> PinnedActionKey {
        if let p = try actionPin() { return p }
        let pin = try await fetchActionKey()
        try store.setSetting(Self.pinKey, String(decoding: try JSONEncoder().encode(pin), as: UTF8.self))
        return pin
    }

    /// Short, comparable form of a signing key: the first 16 bytes of its SHA-256, in groups.
    public static func fingerprint(_ key: Data) -> String {
        let hex = Digests.sha256Hex(key).prefix(32)
        return stride(from: 0, to: hex.count, by: 4).map { i in
            String(hex[hex.index(hex.startIndex, offsetBy: i)..<hex.index(hex.startIndex, offsetBy: i + 4)])
        }.joined(separator: " ")
    }

    public struct Repin: Sendable, Equatable {
        public let keyID: String
        public let oldFingerprint: String?
        public let newFingerprint: String
        public var changed: Bool { oldFingerprint != newFingerprint }
    }

    /// Local administrator action (sudo hachimanctl fleet repin): replaces the pinned
    /// key with the console's current one, fetched over the authenticated channel, after
    /// the console's signing key was deliberately replaced. Never done automatically.
    public func repin() async throws -> Repin {
        let old = try actionPin()
        let fresh = try await fetchActionKey()
        try store.setSetting(Self.pinKey, String(decoding: try JSONEncoder().encode(fresh), as: UTF8.self))
        return Repin(keyID: fresh.keyID, oldFingerprint: old.map { Self.fingerprint($0.publicKey) }, newFingerprint: Self.fingerprint(fresh.publicKey))
    }

    func fetchActionKey() async throws -> PinnedActionKey {
        let resp = try await authorisedGet("/api/v1/device/action-key")
        guard let o = (try? StrictJSON.parse(resp.body, maxBytes: 4096))?.objectValue, Set(o.keys) == ["key_id", "public_key", "deployment_id"],
            let kid = o["key_id"]?.stringValue, (1...64).contains(kid.utf8.count),
            kid.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || $0 == 0x2D || $0 == 0x2E || $0 == 0x5F }),
            let pk = o["public_key"]?.stringValue.flatMap({ Data(base64Encoded: $0) }), pk.count == 32,
            let dep = o["deployment_id"]?.stringValue, (1...128).contains(dep.utf8.count)
        else { throw FleetError.malformedResponse }
        return PinnedActionKey(keyID: kid, publicKey: pk, deploymentID: dep)
    }

    /// One signed page of the deployment's known-malware hashes (verified by the caller).
    public func malwarePage(after: String) async throws -> Data {
        guard after.isEmpty || (after.utf8.count == 64 && after.utf8.allSatisfy(Hex.isLowerHex)) else { throw FleetError.malformedResponse }
        let resp = try await authorisedGet("/api/v1/device/malware-hashes" + (after.isEmpty ? "" : "?after=\(after)"))
        guard resp.status == 200, resp.body.count <= ListVerifier.maxEnvelopeBytes else { throw FleetError.http(resp.status) }
        return resp.body
    }

    /// This device's effective policy, signed (verified by the caller).
    public func fetchConfig() async throws -> Data {
        let resp = try await authorisedGet("/api/v1/device/config")
        guard resp.body.count <= CommandVerifier.maxEnvelopeBytes else { throw FleetError.malformedResponse }
        return resp.body
    }

    /// Pending signed commands, each as the exact envelope bytes to verify.
    public func pollCommands() async throws -> [Data] {
        let resp = try await authorisedGet("/api/v1/device/commands")
        guard let items = (try? StrictJSON.parse(resp.body, maxBytes: 512 * 1024))?["items"]?.arrayValue, items.count <= 25 else {
            throw FleetError.malformedResponse
        }
        return items.map { $0.canonicalData() }
    }

    public func reportCommand(id: String, status: String, detail: String?, output: JSONValue?) async throws {
        guard id.utf8.count == 36, id.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) || $0 == 0x2D }) else { return }
        let (client, cred) = try authorised()
        var body: [String: JSONValue] = ["status": .string(status)]
        if let detail { body["detail"] = .string(String(detail.prefix(512))) }
        if let output { body["output"] = output }
        let resp: HTTPResponse
        do { resp = try await client.post("/api/v1/device/commands/\(id)/result", body: .object(body), credential: cred) } catch { throw FleetError.network }
        try check(resp)
    }

    func authorisedGet(_ path: String) async throws -> HTTPResponse {
        let (client, cred) = try authorised()
        let resp: HTTPResponse
        do { resp = try await client.get(path, credential: cred) } catch { throw FleetError.network }
        try check(resp)
        return resp
    }

    func check(_ resp: HTTPResponse) throws {
        switch SyncOutcome.classify(status: resp.status) {
        case .ok: return
        case .credentialRejected:
            try pause()
            throw FleetError.credentialRejected
        default: throw FleetError.http(resp.status)
        }
    }

    func authorised() throws -> (APIClient, Credential) {
        guard let stored = try credentials.load() else { throw FleetError.notEnrolled }
        if (try store.setting("fleet.paused")) == "1" { throw FleetError.paused }
        return (try api(), stored.credential)
    }

    func pause() throws {
        try store.setSetting("fleet.paused", "1")
        lastError = "credential rejected by console; re-enrol"
    }

    public func heartbeat(state: ProtectionState, coverage: [String: String], counters: [String: Int64] = [:], policyVersion: String? = nil,
                          posture: [String: JSONValue]? = nil) async throws {
        let (client, cred) = try authorised()
        let fda: String = state.fdaRemainingSeconds > 0 ? "granted"
            : (state.reasons.contains(.fdaMissing) || state.reasons.contains(.fdaRevoked)) ? "denied" : "unknown"
        var permission: [String: JSONValue] = ["fda_state": .string(fda), "remaining_validity_seconds": .int(Int64(state.fdaRemainingSeconds))]
        if let v = state.lastVerifiedMicros { permission["verified_at"] = .string(UTCTimestamp.format(micros: v)) }
        var body: JSONValue = [
            "schema_version": 1, "platform": "macos", "agent_version": .string(agentVersion), "os_version": .string(String(osVersion.prefix(64))),
            "protection_status": .string(state.status.rawValue),
            "reason_codes": .array(state.reasons.prefix(16).map { .string($0.rawValue) }),
            "permission": .object(permission), "connectivity": "online", "policy_version": policyVersion.map { .string(String($0.prefix(64))) } ?? .null,
            "counters": .object(Dictionary(uniqueKeysWithValues: counters.prefix(64).map { ($0.key, JSONValue.int(max(0, $0.value))) })),
            "coverage": .object(Dictionary(uniqueKeysWithValues: coverage.prefix(64).map { ($0.key, JSONValue.string(String($0.value.prefix(32)))) })),
        ]
        if let posture, case .object(var o) = body {
            o["posture"] = .object(Dictionary(uniqueKeysWithValues: posture.prefix(64).map { ($0.key, $0.value) }))
            body = .object(o)
        }
        let resp: HTTPResponse
        do { resp = try await client.post("/api/v1/device/heartbeat", body: body, credential: cred) } catch { throw FleetError.network }
        switch SyncOutcome.classify(status: resp.status) {
        case .ok: lastHeartbeat = UTCTimestamp.micros(Date())
        case .credentialRejected:
            try pause()
            throw FleetError.credentialRejected
        default: throw FleetError.http(resp.status)
        }
    }

    /// Uploads one batch of pending alert revisions. Marks a message delivered
    /// only on an explicit per-item receipt (REQ-CLD-018/019).
    @discardableResult
    public func uploadOutbox(nowMicros: Int64) async throws -> Int {
        let (client, cred) = try authorised()
        let batch = try store.claimOutbox(limit: Self.batchSize, nowMicros: nowMicros)
        guard !batch.isEmpty else { return 0 }
        var items: [JSONValue] = []
        for m in batch {
            guard let alert = try? StrictJSON.parse(Data(m.payload.utf8)) else {
                try store.completeOutbox(m.messageID, .permanentFailure("corrupt local payload"))
                continue
            }
            items.append(["message_id": .string(m.messageID), "payload_digest": .string(m.payloadDigest), "alert": alert])
        }
        func retryAll(_ why: String, retryAfter: Int? = nil) throws {
            for m in batch {
                let delay = retry.delay(attempt: m.attempts, retryAfter: retryAfter)
                try store.completeOutbox(m.messageID, .retry(atMicros: nowMicros + Int64(delay) * 1_000_000, error: why))
            }
        }
        let resp: HTTPResponse
        do {
            resp = try await client.post("/api/v1/device/alerts/batch", body: ["schema_version": 1, "items": .array(items)], credential: cred)
        } catch {
            try retryAll("network")
            throw FleetError.network
        }
        switch SyncOutcome.classify(status: resp.status) {
        case .ok:
            let results = try ItemResults.parse(resp.body, sent: batch.map(\.messageID))
            var delivered = 0
            for m in batch {
                switch results[m.messageID] ?? .retry {
                case .delivered:
                    try store.completeOutbox(m.messageID, .delivered)
                    delivered += 1
                case .retry:
                    let delay = retry.delay(attempt: m.attempts, retryAfter: nil)
                    try store.completeOutbox(m.messageID, .retry(atMicros: nowMicros + Int64(delay) * 1_000_000, error: "item retry"))
                case let .permanent(code):
                    try store.completeOutbox(m.messageID, .permanentFailure(code))
                }
            }
            lastUpload = UTCTimestamp.micros(Date())
            return delivered
        case .credentialRejected:
            try retryAll("credential rejected")
            try pause()
            throw FleetError.credentialRejected
        case .retry:
            try retryAll("HTTP \(resp.status)", retryAfter: resp.retryAfter)
            throw FleetError.http(resp.status)
        case .permanent:
            for m in batch { try store.completeOutbox(m.messageID, .permanentFailure("HTTP \(resp.status)")) }
            throw FleetError.http(resp.status)
        }
    }
}
