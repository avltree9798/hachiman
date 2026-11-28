import Foundation
import HachimanDomain
import HachimanSync

/// Builds the iOS heartbeat accepted by the fleet API (REQ-CLD-019/023). It
/// carries only risk level, finding IDs and protection state: no browsing data,
/// message content, location or identifiers beyond the enrolled device ID.
public enum FleetReport {
    public struct Error: Swift.Error, Equatable { public let reason: String }

    /// Console base URL: https only, no credentials, no path.
    public static func consoleURL(_ raw: String) throws -> URL {
        do { return try ConsoleURL.parse(raw) } catch {
            throw Error(reason: "Enter an https:// address with no path, like https://fleet.example.com")
        }
    }

    public static func heartbeat(summary: RiskSummary, safariProtectionOn: Bool?, wifiCheck: Bool, osVersion: String,
                                 agentVersion: String, scannedAtMicros: Int64) -> JSONValue {
        let elevated = summary.level >= .high
        let reasons = summary.findings.prefix(16).map { JSONValue.string(String($0.id.prefix(64))) }
        var posture: [String: JSONValue] = [
            "risk_level": .string(summary.level.rawValue),
            "findings": .int(Int64(summary.findings.count)),
        ]
        for f in summary.findings.prefix(40) { posture[String(f.id.prefix(64))] = .string(f.severity.rawValue) }
        return [
            "schema_version": 1,
            "platform": "ios",
            "agent_version": .string(String(agentVersion.prefix(32))),
            "os_version": .string(String(osVersion.prefix(64))),
            "protection_status": elevated ? "degraded" : "protected",
            "reason_codes": .array(Array(reasons)),
            "connectivity": "online",
            "counters": [:],
            "coverage": [
                "web.safari": .string(safariProtectionOn.map { $0 ? "on" : "off" } ?? "unknown"),
                "sms.filter": "user_configured",
                "network.tls": "on",
                "network.wifi": .string(wifiCheck ? "on" : "off"),
                "device.integrity": "on",
            ],
            "posture": .object(posture),
            "last_observation_at": .string(UTCTimestamp.format(micros: scannedAtMicros)),
        ]
    }
}
