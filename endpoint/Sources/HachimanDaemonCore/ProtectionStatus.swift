import Foundation
import HachimanDomain
@_exported import HachimanIPC


public enum ProtectionLevel: String, Sendable, Codable { case protected, degraded, unprotected }

public enum ReasonCode: String, Sendable, Codable, CaseIterable {
    case extensionNotInstalled = "extension_not_installed"
    case extensionAwaitingApproval = "extension_awaiting_approval"
    case extensionDenied = "extension_denied"
    case extensionDisabled = "extension_disabled"
    case esNotEntitled = "es_not_entitled"
    case esNotPrivileged = "es_not_privileged"
    case esClientFailed = "es_client_failed"
    case fdaMissing = "fda_missing"
    case fdaRevoked = "fda_revoked"
    case fdaUnknown = "fda_unknown"
    case fdaVerificationStale = "fda_verification_stale"
    case sensorStopped = "sensor_stopped"
    case sensorHealthStale = "sensor_health_stale"
    case ipcDisconnected = "ipc_disconnected"
    case mandatorySubscriptionMissing = "mandatory_subscription_missing"
    case eventLossElevated = "event_loss_elevated"
    case hashCoverageLow = "hash_coverage_low"
    case noHealthEvidence = "no_health_evidence"
}

public struct ProtectionState: Sendable, Equatable, Codable {
    public let status: ProtectionLevel
    public let reasons: [ReasonCode]
    public let evaluatedAtMicros: Int64
    public let lastVerifiedMicros: Int64?
    /// Remaining validity of positive FDA evidence, reported to the cloud.
    public let fdaRemainingSeconds: Int
    /// P0 copy must describe detection coverage, never prevention (REQ-EPT-022).
    public var scope: String { "detection_only" }
}

/// Pure, deterministic status evaluation (REQ-EPT-020/021/022 condition table).
public struct ProtectionPolicy: Sendable {
    public var fdaMaxAgeMicros: Int64 = 300 * 1_000_000  // SEC-FDA-004a
    public var sensorHeartbeatMaxAgeMicros: Int64 = 60 * 1_000_000  // REQ-EPT-019 (≥ every 60 s)
    public var maxEventLossRatio = 0.01  // provisional; replaced by the validated M0 threshold
    public var minHashCoverageRatio = 0.9  // provisional; replaced by the validated M0 threshold
    public init() {}

    public func evaluate(_ snapshot: SensorHealthSnapshot?, nowMicros: Int64) -> ProtectionState {
        guard let h = snapshot else {
            return ProtectionState(status: .unprotected, reasons: [.noHealthEvidence], evaluatedAtMicros: nowMicros, lastVerifiedMicros: nil, fdaRemainingSeconds: 0)
        }
        var blocking: [ReasonCode] = []
        switch h.extensionState {
        case .activatedEnabled: break
        case .notInstalled, .uninstalling: blocking.append(.extensionNotInstalled)
        case .awaitingUserApproval, .replacementPending: blocking.append(.extensionAwaitingApproval)
        case .denied: blocking.append(.extensionDenied)
        case .activatedDisabled: blocking.append(.extensionDisabled)
        }
        switch h.clientResult {
        case .success: break
        case .errNotEntitled: blocking.append(.esNotEntitled)
        case .errNotPermitted: blocking.append(.fdaMissing)
        case .errNotPrivileged: blocking.append(.esNotPrivileged)
        case .notAttempted: blocking.append(.sensorStopped)
        case .errTooManyClients, .errInvalidArgument, .errInternal: blocking.append(.esClientFailed)
        }
        var lastVerified: Int64?
        var remaining = 0
        switch h.fdaEvidence {
        case .unknown: blocking.append(.fdaUnknown)
        case .denied: if !blocking.contains(.fdaMissing) { blocking.append(.fdaMissing) }
        case .revoked: blocking.append(.fdaRevoked)
        case let .granted(at):
            lastVerified = at
            let age = nowMicros - at
            if age < 0 || age > fdaMaxAgeMicros {
                blocking.append(.fdaVerificationStale)  // future-dated evidence is not trusted either
            } else {
                remaining = Int((fdaMaxAgeMicros - age) / 1_000_000)
            }
        }
        if !h.mandatorySubscriptions.isSubset(of: h.activeSubscriptions) { blocking.append(.mandatorySubscriptionMissing) }
        if !h.sessionAlive { blocking.append(.sensorStopped) }
        if !h.ipcConnected { blocking.append(.ipcDisconnected) }
        let hbAge = nowMicros - h.lastHeartbeatMicros
        if hbAge < 0 || hbAge > sensorHeartbeatMaxAgeMicros { blocking.append(.sensorHealthStale) }

        if !blocking.isEmpty {
            return ProtectionState(status: .unprotected, reasons: dedup(blocking), evaluatedAtMicros: nowMicros, lastVerifiedMicros: lastVerified, fdaRemainingSeconds: 0)
        }
        var degraded: [ReasonCode] = []
        if !(h.eventLossRatio <= maxEventLossRatio) { degraded.append(.eventLossElevated) }  // NaN-safe
        if !(h.hashCoverageRatio >= minHashCoverageRatio) { degraded.append(.hashCoverageLow) }
        return ProtectionState(
            status: degraded.isEmpty ? .protected : .degraded, reasons: degraded, evaluatedAtMicros: nowMicros,
            lastVerifiedMicros: lastVerified, fdaRemainingSeconds: remaining)
    }

    private func dedup(_ r: [ReasonCode]) -> [ReasonCode] {
        var seen = Set<ReasonCode>()
        return r.filter { seen.insert($0).inserted }
    }
}

/// Operational health event. HEALTH-001 is operational, never a malware detection (REQ-EPT-021).
public struct HealthEvent: Sendable, Equatable, Codable {
    public enum Kind: String, Sendable, Codable { case episodeStarted = "episode_started", episodeEnded = "episode_ended", escalated }
    public let ruleID: String
    public let kind: Kind
    public let severity: Severity
    public let status: ProtectionLevel
    public let reasons: [ReasonCode]
    public let atMicros: Int64
    public let outageStartMicros: Int64?
    public let outageEndMicros: Int64?
    public let disclosure: String
    public var isOperational: Bool { true }
}

/// Deduplicates health events per failure episode. Acknowledgement records that
/// a person has seen the alert; it cannot clear the underlying state (REQ-EPT-021).
public struct HealthEpisodeTracker: Sendable {
    public private(set) var current: ProtectionState?
    public private(set) var episodeStart: Int64?
    public private(set) var acknowledged = false
    var episodeLevel: ProtectionLevel?

    public init() {}

    public mutating func acknowledge() { acknowledged = true }

    public mutating func observe(_ state: ProtectionState, nowMicros: Int64) -> [HealthEvent] {
        defer { current = state }
        var events: [HealthEvent] = []
        let failing = state.status != .protected
        if failing {
            if episodeStart == nil {
                episodeStart = nowMicros
                acknowledged = false
                episodeLevel = state.status
                events.append(event(.episodeStarted, state, nowMicros))
            } else if state.status == .unprotected, episodeLevel == .degraded {
                episodeLevel = .unprotected
                events.append(event(.escalated, state, nowMicros))
            }
        } else if let start = episodeStart {
            events.append(
                HealthEvent(
                    ruleID: "HEALTH-001", kind: .episodeEnded, severity: .informational, status: state.status, reasons: [],
                    atMicros: nowMicros, outageStartMicros: start, outageEndMicros: nowMicros,
                    disclosure: "Protection revalidated. Events during the outage interval were not observed and cannot be backfilled."))
            episodeStart = nil
            episodeLevel = nil
            acknowledged = false
        }
        return events
    }

    private func event(_ kind: HealthEvent.Kind, _ s: ProtectionState, _ now: Int64) -> HealthEvent {
        let critical = s.status == .unprotected
        return HealthEvent(
            ruleID: "HEALTH-001", kind: kind, severity: critical ? .critical : .high, status: s.status, reasons: s.reasons,
            atMicros: now, outageStartMicros: episodeStart, outageEndMicros: nil,
            disclosure: critical
                ? "Endpoint protection is not active. Monitoring is incomplete until all checks pass again."
                : "Monitoring is degraded; some events may not be observed.")
    }
}
