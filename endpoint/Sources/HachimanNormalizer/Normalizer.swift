import CryptoKit
import Foundation
import HachimanDomain

/// Stable event IDs from boot identity, sensor session and ordinal (REQ-EPT-009),
/// so IPC retries and replays keep the same ID.
public enum EventIDs {
    public static func derive(bootID: String, session: String, ordinal: UInt64) -> String {
        var bytes = Array(SHA256.hash(data: Data("hachiman.event.v1|\(bootID)|\(session)|\(ordinal)".utf8)).prefix(16))
        bytes[6] = (bytes[6] & 0x0F) | 0x80  // version 8
        bytes[8] = (bytes[8] & 0x3F) | 0x80  // RFC 9562 variant
        let h = Hex.encode(bytes)
        let c = Array(h)
        return "\(String(c[0..<8]))-\(String(c[8..<12]))-\(String(c[12..<16]))-\(String(c[16..<20]))-\(String(c[20..<32]))"
    }
}

/// Derived from native code-signing flags. A trust label, not a verdict:
/// ad-hoc signing is not malicious, and team-signed is not "trusted" (REQ-EPT-011).
public enum SignatureStatus: String, Sendable {
    case unsigned, adhoc, platform, teamSigned = "team_signed", invalid, unknown

    static let csValid: UInt32 = 0x0000_0001
    static let csAdhoc: UInt32 = 0x0000_0002

    public static func derive(flags: UInt32?, signingID: String?, teamID: String?, isPlatformBinary: Bool) -> SignatureStatus {
        guard let flags else { return .unknown }
        if flags == 0, signingID == nil { return .unsigned }
        guard flags & csValid != 0 else { return .invalid }
        if isPlatformBinary { return .platform }
        if flags & csAdhoc != 0 { return .adhoc }
        if let t = teamID, !t.isEmpty { return .teamSigned }
        return .unknown
    }
}

/// Event contract v1 checks (REQ-EPT-025). Unknown additive fields are
/// tolerated; unknown major versions are rejected with an observable error.
public enum EventValidator {
    public enum Error: Swift.Error, Equatable {
        case notObject, missing(String), unsupportedMajorVersion(Int64), invalid(String)
    }
    static let sources: Set<String> = ["native_es", "inventory", "mobile_posture", "user_url_check", "approved_network_provider", "replay"]

    public static func validate(_ e: JSONValue, allowReplay: Bool = false) throws {
        guard let o = e.objectValue else { throw Error.notObject }
        guard let v = o["schema_version"]?.intValue else { throw Error.missing("schema_version") }
        guard v == 1 else { throw Error.unsupportedMajorVersion(v) }
        for k in ["event_id", "platform", "source", "kind", "occurred_at", "observed_at"] where o[k]?.stringValue == nil {
            throw Error.missing(k)
        }
        guard ["macos", "ios"].contains(o["platform"]!.stringValue!) else { throw Error.invalid("platform") }
        let src = o["source"]!.stringValue!
        guard sources.contains(src), src != "replay" || allowReplay else { throw Error.invalid("source") }
        for k in ["occurred_at", "observed_at"] where UTCTimestamp.parseMicros(o[k]!.stringValue!) == nil { throw Error.invalid(k) }
    }
}

/// Deterministic, conservative path redaction for anything leaving the device (REQ-EPT-026, REQ-SEC-001).
public enum Redactor {
    public static func path(_ p: String) -> String {
        var parts = p.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        func mask(after prefix: [String], count: Int) {
            guard parts.count > prefix.count, Array(parts[0..<prefix.count]) == prefix else { return }
            let end = min(parts.count, prefix.count + count)
            parts.replaceSubrange(prefix.count..<end, with: ["~"])
        }
        mask(after: ["", "Users"], count: 1)
        mask(after: ["", "Volumes"], count: 1)
        mask(after: ["", "private", "var", "folders"], count: 2)
        mask(after: ["", "var", "folders"], count: 2)
        return parts.joined(separator: "/")
    }
}

/// Allowlist-only cloud evidence snapshot (NFR-08). Anything not listed is dropped:
/// arguments, environment, prompts, file contents and credentials never leave the device.
public enum UploadSnapshot {
    static let allowed: [String: [String: Bool]] = [
        // field -> redact-as-path?
        "process": [
            "executable_path": true, "executable_basename": false, "signing_id": false, "team_id": false,
            "signature_status": false, "cdhash": false, "sha256": false, "tool_family": false, "is_platform_binary": false,
        ],
        "target": ["path": true, "action": false, "result": false, "sha256": false, "detection": false],
        "persistence": ["item_type": false, "action": false, "executable_path": true, "executable_sha256": false, "label": false,
                        "executable_signature_status": false, "change": false],
        "security": [:],
    ]
    static let topLevel: Set<String> = ["event_id", "kind", "occurred_at", "platform", "source"]

    /// Per parent in the lineage: the same allowlist as `process` (paths redacted).
    static let lineageFields: [String: Bool] = ["executable_path": true, "signing_id": false, "team_id": false,
                                                "signature_status": false, "is_platform_binary": false]
    public static let maxLineage = 5

    /// `lineage`: the process's ancestors, nearest first (the detection pipeline's ancestry chain).
    public static func build(from event: JSONValue, lineage: [JSONValue] = []) -> JSONValue {
        var out = buildEvent(event)
        let parents: [JSONValue] = lineage.prefix(maxLineage).compactMap { p in
            guard let o = p.objectValue else { return nil }
            var sec: [String: JSONValue] = [:]
            for (f, isPath) in lineageFields {
                switch o[f] {
                case let .string(s)?: sec[f] = .string(isPath ? Redactor.path(String(s.prefix(1024))) : String(s.prefix(256)))
                case let v? where v == .bool(true) || v == .bool(false): sec[f] = v
                default: continue
                }
            }
            return sec.isEmpty ? nil : .object(sec)
        }
        if !parents.isEmpty, case .object(var o) = out {
            o["lineage"] = .array(parents)
            out = .object(o)
        }
        return out
    }

    static func buildEvent(_ event: JSONValue) -> JSONValue {
        var out: [String: JSONValue] = [:]
        for k in topLevel { if let v = event[k], case .string = v { out[k] = v } }
        for (section, fields) in allowed {
            guard let obj = event[section]?.objectValue else { continue }
            var sec: [String: JSONValue] = [:]
            for (f, isPath) in fields {
                guard let v = obj[f] else { continue }
                switch v {
                case let .string(s): sec[f] = .string(isPath ? Redactor.path(String(s.prefix(1024))) : String(s.prefix(256)))
                case .bool, .int: sec[f] = v
                default: continue
                }
            }
            if !sec.isEmpty { out[section] = .object(sec) }
        }
        return .object(out)
    }
}
