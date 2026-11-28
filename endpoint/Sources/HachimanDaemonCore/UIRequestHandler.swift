import Foundation
import HachimanDomain
import HachimanIPC
import HachimanNormalizer
import HachimanStore

public enum HandlerError: Error, Sendable, Equatable { case forbidden, notFound, invalid(String) }

/// Serves allowlisted UI/CLI requests. Peer identity is authenticated by the XPC
/// code-signing requirement; authorisation is per method and per user
/// (REQ-EPT-030/033). Read-only methods need an authorised reader, and changes
/// need an administrator.
public actor UIRequestHandler {
    let store: LocalStore
    let statusProvider: @Sendable () async -> ProtectionState
    let adminCheck: @Sendable (uid_t) -> Bool
    let readerCheck: @Sendable (uid_t) -> Bool
    let fleet: FleetLink?

    public init(store: LocalStore, statusProvider: @escaping @Sendable () async -> ProtectionState,
                adminCheck: @escaping @Sendable (uid_t) -> Bool, readerCheck: @escaping @Sendable (uid_t) -> Bool, fleet: FleetLink? = nil) {
        self.store = store
        self.fleet = fleet
        self.statusProvider = statusProvider
        self.adminCheck = adminCheck
        self.readerCheck = readerCheck
    }

    public func handle(_ req: UIRequest, peerUID: uid_t) async throws -> JSONValue {
        guard readerCheck(peerUID) || adminCheck(peerUID) else { throw HandlerError.forbidden }
        if !req.isReadOnly, !adminCheck(peerUID) { throw HandlerError.forbidden }
        switch req {
        case .status:
            let s = await statusProvider()
            var o: [String: JSONValue] = [
                "status": .string(s.status.rawValue), "reasons": .array(s.reasons.map { .string($0.rawValue) }),
                "evaluated_at": .string(UTCTimestamp.format(micros: s.evaluatedAtMicros)), "scope": .string(s.scope),
                "fda_remaining_seconds": .int(Int64(s.fdaRemainingSeconds)),
            ]
            if let v = s.lastVerifiedMicros { o["last_verified_at"] = .string(UTCTimestamp.format(micros: v)) }
            return .object(o)
        case let .listAlerts(status, limit, cursor):
            let (page, next) = try store.listAlerts(status: status, limit: limit, cursor: cursor)
            var o: [String: JSONValue] = ["items": .array(page.map(Self.json))]
            o["next_cursor"] = next.map(JSONValue.string) ?? .null
            return .object(o)
        case let .alertDetail(id):
            guard let a = try store.alert(id) else { throw HandlerError.notFound }
            return Self.json(a)
        case let .setAlertStatus(id, status, reason):
            do { try store.setStatus(id, to: status, reason: reason) } catch let e as StoreError { throw HandlerError.invalid(String(describing: e)) }
            return ["ok": true]
        case .exportAlerts(let format):
            let (page, _) = try store.listAlerts(status: nil, limit: 100, cursor: nil)
            switch format {
            case .json: return ["alerts": .array(page.map(Self.json))]
            case .csv: return ["csv": .string(Self.csv(page))]
            }
        case .deleteLocalData:
            try store.deleteAllLocalData()
            return ["ok": true]
        case .listRules, .setRuleEnabled, .huntEvents:
            throw HandlerError.invalid("not available in this build")
        case .fleetStatus:
            guard let fleet else { return ["enrolled": false, "configured": false] }
            let s = await fleet.status()
            var o: [String: JSONValue] = ["enrolled": .bool(s.enrolled), "configured": .bool(s.baseURL != nil), "paused": .bool(s.paused)]
            if let u = s.baseURL { o["base_url"] = .string(u) }
            if let d = s.deviceID { o["device_id"] = .string(d) }
            if let h = s.lastHeartbeatMicros { o["last_heartbeat_at"] = .string(UTCTimestamp.format(micros: h)) }
            if let u = s.lastUploadMicros { o["last_upload_at"] = .string(UTCTimestamp.format(micros: u)) }
            if let e = s.lastError { o["last_error"] = .string(e) }
            return .object(o)
        case let .fleetConfigure(url):
            guard let fleet else { throw HandlerError.invalid("fleet link unavailable") }
            return await Self.fleetResult { try await fleet.configure(baseURL: url) }
        case let .fleetEnrol(token):
            guard let fleet else { throw HandlerError.invalid("fleet link unavailable") }
            return await Self.fleetResult { try await fleet.enrol(token: token.value) }
        case .fleetUnenrol:
            guard let fleet else { throw HandlerError.invalid("fleet link unavailable") }
            return await Self.fleetResult { try await fleet.unenrol() }
        case .fleetRepin:
            guard let fleet else { throw HandlerError.invalid("fleet link unavailable") }
            var out: FleetLink.Repin?
            let r = await Self.fleetResult { out = try await fleet.repin() }
            guard let out else { return r }
            var o: [String: JSONValue] = ["ok": true, "changed": .bool(out.changed), "key_id": .string(out.keyID),
                                          "new_fingerprint": .string(out.newFingerprint)]
            if let f = out.oldFingerprint { o["old_fingerprint"] = .string(f) }
            return .object(o)
        }
    }

    /// Maps fleet operations to a fixed set of error codes. No server bodies,
    /// tokens or credentials are ever reflected to the caller.
    static func fleetResult(_ op: () async throws -> Void) async -> JSONValue {
        do {
            try await op()
            return ["ok": true]
        } catch let e as FleetError {
            let code: String = switch e {
            case .invalidBaseURL: "invalid_base_url"
            case .notConfigured: "not_configured"
            case .alreadyEnrolled: "already_enrolled"
            case .notEnrolled: "not_enrolled"
            case .invalidToken: "invalid_token"
            case .tokenRejected: "token_rejected"
            case .credentialRejected: "credential_rejected"
            case .paused: "paused"
            case .http(let s): "http_\(s)"
            case .malformedResponse: "malformed_response"
            case .network: "network_unreachable"
            }
            return ["ok": false, "error": .string(code)]
        } catch {
            return ["ok": false, "error": "internal"]
        }
    }

    static func json(_ a: StoredAlert) -> JSONValue {
        [
            "alert_id": .string(a.alertID), "rule_id": .string(a.ruleID), "rule_version": .int(Int64(a.ruleVersion)),
            "severity": .string(a.severity.rawValue), "confidence": .string(a.confidence.rawValue), "status": .string(a.status.rawValue),
            "first_seen_at": .string(UTCTimestamp.format(micros: a.firstSeenMicros)), "last_seen_at": .string(UTCTimestamp.format(micros: a.lastSeenMicros)),
            "count": .int(Int64(a.occurrenceCount)), "summary": .string(a.summary),
        ]
    }

    /// CSV with redaction by default and spreadsheet formula prefixes neutralised (REQ-DET-013).
    static func csv(_ alerts: [StoredAlert]) -> String {
        func cell(_ s: String) -> String {
            var v = Redactor.path(s)
            v = v.split(separator: " ", omittingEmptySubsequences: false).map { Redactor.path(String($0)) }.joined(separator: " ")
            if let f = v.first, "=+-@\t\r".contains(f) { v = "'" + v }
            return "\"" + v.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        var lines = ["alert_id,rule_id,severity,confidence,status,first_seen_at,last_seen_at,count,summary"]
        for a in alerts {
            lines.append([a.alertID, a.ruleID, a.severity.rawValue, a.confidence.rawValue, a.status.rawValue,
                          UTCTimestamp.format(micros: a.firstSeenMicros), UTCTimestamp.format(micros: a.lastSeenMicros),
                          String(a.occurrenceCount), a.summary].map(cell).joined(separator: ","))
        }
        return lines.joined(separator: "\n") + "\n"
    }
}
