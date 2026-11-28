import Foundation
import HachimanCrypto
import HachimanDomain

/// A verified device policy from the console.
public struct VerifiedConfig: Sendable, Equatable, Codable {
    public let scope: String
    public let version: Int64
    public let issuedAtMicros: Int64
    public let disabledRules: Set<String>
    public let severityOverrides: [String: String]
    public let allowLiveShell: Bool
    public let blockedDomains: [String]
    public let blockedIPs: [String]

    /// Reported to the console as the applied policy version.
    public var label: String { "\(scope == "default" ? "default" : String(scope.prefix(8)))@\(version)" }
}

/// Verifies `hachiman.config` envelopes with the same pinned key as commands. The
/// payload type differs, so a policy can never be accepted as a command or the reverse.
public struct ConfigVerifier: Sendable {
    static let payloadKeys: Set<String> = ["v", "type", "deployment_id", "device_id", "scope", "version", "settings", "issued_at", "not_after"]
    static let severities: Set<String> = ["informational", "low", "medium", "high", "critical"]
    static let settingKeys: Set<String> = ["disabled_rules", "severity_overrides", "allow_live_shell", "blocked_domains", "blocked_ips", "auto_response"]
    static let autoResponses: Set<String> = ["contain", "contain_and_quarantine"]

    public let pin: PinnedActionKey
    public let deviceID: String

    public init(pin: PinnedActionKey, deviceID: String) {
        self.pin = pin
        self.deviceID = deviceID
    }

    static func isRuleID(_ s: String) -> Bool {
        (1...32).contains(s.utf8.count) && s.utf8.allSatisfy { (0x41...0x5A).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2D }
    }

    public func verify(envelope: Data, nowMicros: Int64, lastAppliedIssuedAt: Int64?) throws -> VerifiedConfig {
        guard envelope.count <= CommandVerifier.maxEnvelopeBytes, let env = (try? StrictJSON.parse(envelope, maxBytes: CommandVerifier.maxEnvelopeBytes))?.objectValue,
            Set(env.keys) == ["key_id", "payload", "signature"], let keyID = env["key_id"]?.stringValue,
            let p64 = env["payload"]?.stringValue, let s64 = env["signature"]?.stringValue
        else { throw CommandRejection.malformed }
        guard keyID == pin.keyID else { throw CommandRejection.unknownKey }
        guard let payload = Data(base64Encoded: p64), !payload.isEmpty, let sig = Data(base64Encoded: s64), sig.count == 64 else { throw CommandRejection.malformed }
        guard Signatures.verifyEd25519(publicKey: pin.publicKey, signature: sig, message: payload) else { throw CommandRejection.badSignature }

        guard let p = (try? StrictJSON.parse(payload, maxBytes: CommandVerifier.maxEnvelopeBytes))?.objectValue, Set(p.keys) == Self.payloadKeys,
            p["v"]?.intValue == 1, p["type"]?.stringValue == "hachiman.config",
            let deployment = p["deployment_id"]?.stringValue, let device = p["device_id"]?.stringValue,
            let scope = p["scope"]?.stringValue, scope == "default" || scope.utf8.count == 36,
            let version = p["version"]?.intValue, version >= 0,
            let issued = p["issued_at"]?.stringValue.flatMap(UTCTimestamp.parseMicros),
            let notAfter = p["not_after"]?.stringValue.flatMap(UTCTimestamp.parseMicros),
            let s = p["settings"]?.objectValue, Set(s.keys) == Self.settingKeys,
            let disabledList = s["disabled_rules"]?.arrayValue, disabledList.count <= 512,
            let overrides = s["severity_overrides"]?.objectValue, overrides.count <= 512,
            case .bool(let shell)? = s["allow_live_shell"],
            let domainList = s["blocked_domains"]?.arrayValue, domainList.count <= 1000,
            let ipList = s["blocked_ips"]?.arrayValue, ipList.count <= 1000,
            let auto = s["auto_response"]?.objectValue, auto.count <= 512,
            auto.allSatisfy({ Self.isRuleID($0.key) && ($0.value.stringValue.map(Self.autoResponses.contains) ?? false) })
        else { throw CommandRejection.malformed }
        let domains = domainList.compactMap(\.stringValue).filter { $0.utf8.count <= 253 }
        let ips = ipList.compactMap(\.stringValue).filter { $0.utf8.count <= 45 }
        guard domains.count == domainList.count, ips.count == ipList.count else { throw CommandRejection.malformed }
        let disabled = disabledList.compactMap(\.stringValue)
        guard disabled.count == disabledList.count, disabled.allSatisfy(Self.isRuleID) else { throw CommandRejection.malformed }
        var sev: [String: String] = [:]
        for (k, v) in overrides {
            guard Self.isRuleID(k), let v = v.stringValue, Self.severities.contains(v) else { throw CommandRejection.malformed }
            sev[k] = v
        }

        guard device == deviceID else { throw CommandRejection.wrongDevice }
        guard deployment == pin.deploymentID else { throw CommandRejection.wrongDeployment }
        guard issued <= nowMicros + CommandVerifier.clockSkewMicros else { throw CommandRejection.notYetValid }
        guard nowMicros <= notAfter else { throw CommandRejection.expired }
        if let last = lastAppliedIssuedAt, issued < last { throw CommandRejection.replayed }  // no rollback
        return VerifiedConfig(scope: scope, version: version, issuedAtMicros: issued, disabledRules: Set(disabled),
                              severityOverrides: sev, allowLiveShell: shell, blockedDomains: domains, blockedIPs: ips)
    }
}
