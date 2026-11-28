import Foundation
import HachimanCrypto
import HachimanDomain

/// Why a command was refused. Raw values match the cross-language fixture
/// (rules/fixtures/actions/commands.json) and are reported to the console.
public enum CommandRejection: String, Error, Sendable, Equatable {
    case malformed = "malformed"
    case unknownKey = "unknown_key"
    case badSignature = "bad_signature"
    case wrongDevice = "wrong_device"
    case wrongDeployment = "wrong_deployment"
    case ttlTooLong = "ttl_too_long"
    case notYetValid = "not_yet_valid"
    case expired = "expired"
    case replayed = "replayed"
    case unsupportedAction = "unsupported_action"
    case invalidParams = "invalid_params"
    case wrongSession = "wrong_session"
    case outOfOrder = "out_of_order"
}

/// The console's action-signing key, pinned on first fetch together with the
/// deployment it belongs to. It is never replaced automatically.
public struct PinnedActionKey: Sendable, Equatable, Codable {
    public let keyID: String
    public let publicKey: Data
    public let deploymentID: String

    public init(keyID: String, publicKey: Data, deploymentID: String) {
        self.keyID = keyID
        self.publicKey = publicKey
        self.deploymentID = deploymentID
    }
}

public enum ResponseAction: Sendable, Equatable {
    case collectDiagnostics
    case isolate
    case release
    case killProcess(pid: Int32, startTimeMicros: Int64)
    case quarantineFile(path: String, sha256: String)
    case shellOpen(sessionID: String, maxSeconds: Int)
    case collectProcesses
    case collectSoftware
    case collectNetwork
    case containExecutable(sha256: String, quarantine: Bool)
    case hunt(type: String, value: String)
    case updateAgent(version: String, sha256: String, size: Int)
    case removePersistence(path: String, sha256: String)
    case killProcessTree(pid: Int32, startTimeMicros: Int64)
    case collectForensics
    case scanFiles

    public var name: String {
        switch self {
        case .collectDiagnostics: "collect_diagnostics"
        case .isolate: "isolate"
        case .release: "release"
        case .killProcess: "kill_process"
        case .quarantineFile: "quarantine_file"
        case .shellOpen: "shell_open"
        case .collectProcesses: "collect_processes"
        case .collectSoftware: "collect_software"
        case .collectNetwork: "collect_network"
        case .containExecutable: "contain_executable"
        case .hunt: "hunt"
        case .updateAgent: "update_agent"
        case .removePersistence: "remove_persistence"
        case .killProcessTree: "kill_process_tree"
        case .collectForensics: "collect_forensics"
        case .scanFiles: "scan_files"
        }
    }
}

public struct VerifiedCommand: Sendable, Equatable {
    public let id: String
    public let action: ResponseAction
    public let reason: String?
    public let issuer: String
    public let issuedAtMicros: Int64
    public let notAfterMicros: Int64
}

/// Parameter rules, enforced on the device independently of the console.
public enum ActionValidation {
    /// Must equal PROTECTED_PREFIXES in cloud/src/services/commands.py (a test checks).
    public static let protectedPrefixes = [
        "/System/", "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/",
        "/private/var/db/", "/Library/Apple/", "/Library/Application Support/Hachiman/",
        "/Applications/Hachiman.app/",
    ]

    public static func isSafeQuarantinePath(_ path: String) -> Bool {
        guard path.hasPrefix("/"), path.utf8.count <= 1024, !path.contains("\u{0}"), !path.contains("//") else { return false }
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        guard !parts.contains(".."), !parts.dropFirst().contains(".") else { return false }
        return !protectedPrefixes.contains { path.hasPrefix($0) }
    }

    static func isSHA256(_ s: String) -> Bool {
        s.utf8.count == 64 && s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    static func parse(_ name: String, _ params: [String: JSONValue]) throws -> ResponseAction {
        switch name {
        case "collect_forensics":
            guard params.isEmpty else { throw CommandRejection.invalidParams }
            return .collectForensics
        case "scan_files":
            guard params.isEmpty else { throw CommandRejection.invalidParams }
            return .scanFiles
        case "remove_persistence":
            guard Set(params.keys) == ["path", "sha256"], let path = params["path"]?.stringValue, let sha = params["sha256"]?.stringValue,
                isLaunchdPlistPath(path), isSHA256(sha)
            else { throw CommandRejection.invalidParams }
            return .removePersistence(path: path, sha256: sha)
        case "kill_process_tree":
            guard Set(params.keys) == ["pid", "start_time"], let pid = params["pid"]?.intValue, let start = params["start_time"]?.intValue,
                (2...99_999).contains(pid), start >= 1
            else { throw CommandRejection.invalidParams }
            return .killProcessTree(pid: Int32(pid), startTimeMicros: start)
        case "collect_diagnostics", "isolate", "release", "collect_processes", "collect_software", "collect_network":
            guard params.isEmpty else { throw CommandRejection.invalidParams }
            switch name {
            case "isolate": return .isolate
            case "release": return .release
            case "collect_processes": return .collectProcesses
            case "collect_software": return .collectSoftware
            case "collect_network": return .collectNetwork
            default: return .collectDiagnostics
            }
        case "kill_process":
            guard Set(params.keys) == ["pid", "start_time"], let pid = params["pid"]?.intValue, let start = params["start_time"]?.intValue,
                (2...99_999).contains(pid), start >= 1
            else { throw CommandRejection.invalidParams }
            return .killProcess(pid: Int32(pid), startTimeMicros: start)
        case "quarantine_file":
            guard Set(params.keys) == ["path", "sha256"], let path = params["path"]?.stringValue, let sha = params["sha256"]?.stringValue,
                isSafeQuarantinePath(path), isSHA256(sha)
            else { throw CommandRejection.invalidParams }
            return .quarantineFile(path: path, sha256: sha)
        case "hunt":
            guard Set(params.keys) == ["type", "value"], let t = params["type"]?.stringValue, let v = params["value"]?.stringValue,
                isValidHunt(type: t, value: v)
            else { throw CommandRejection.invalidParams }
            return .hunt(type: t, value: v)
        case "contain_executable":
            guard Set(params.keys) == ["sha256", "quarantine"], let sha = params["sha256"]?.stringValue, isSHA256(sha),
                case .bool(let q)? = params["quarantine"]
            else { throw CommandRejection.invalidParams }
            return .containExecutable(sha256: sha, quarantine: q)
        case "update_agent":
            // No URL: a Mac only downloads releases from its own pinned console.
            guard Set(params.keys) == ["version", "sha256", "size"], let v = params["version"]?.stringValue, isAgentVersion(v),
                let sha = params["sha256"]?.stringValue, isSHA256(sha),
                let size = params["size"]?.intValue, (1...Int64(maxAgentUpdateBytes)).contains(size)
            else { throw CommandRejection.invalidParams }
            return .updateAgent(version: v, sha256: sha, size: Int(size))
        case "shell_open":
            guard Set(params.keys) == ["session_id", "max_seconds"], let sid = params["session_id"]?.stringValue, isUUID(sid),
                let secs = params["max_seconds"]?.intValue, (60...1800).contains(secs)
            else { throw CommandRejection.invalidParams }
            return .shellOpen(sessionID: sid, maxSeconds: Int(secs))
        default:
            throw CommandRejection.unsupportedAction
        }
    }

    public static let maxAgentUpdateBytes = 100 << 20

    /// A plist directly inside a launchd folder (same rule as the console).
    public static func isLaunchdPlistPath(_ p: String) -> Bool {
        guard p.utf8.count <= 1024, p.hasSuffix(".plist"), !p.contains("\u{0}"), !p.contains("//") else { return false }
        let parts = p.split(separator: "/", omittingEmptySubsequences: false)
        guard !parts.contains(".."), !parts.contains("."), let name = parts.last, !name.isEmpty else { return false }
        let dir = parts.dropLast().joined(separator: "/")
        if dir == "/Library/LaunchDaemons" || dir == "/Library/LaunchAgents" { return true }
        return parts.count == 6 && parts[1] == "Users" && !parts[2].isEmpty && parts[3] == "Library" && parts[4] == "LaunchAgents"
    }

    /// MAJOR.MINOR.PATCH, each 1-4 digits. Same rule as the console.
    public static func isAgentVersion(_ s: String) -> Bool {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 3 && parts.allSatisfy { (1...4).contains($0.count) && $0.allSatisfy(\.isASCII) && $0.allSatisfy(\.isNumber) }
    }

    /// Where a Mac fetches a release: its own console, authenticated with its device credential.
    public static func agentReleasePath(_ version: String) -> String { "/api/v1/device/agent-releases/\(version)" }

    /// Same rules as the cloud (and HuntQuery on the responder).
    public static func isValidHunt(type: String, value: String) -> Bool {
        switch type {
        case "sha256": return isSHA256(value)
        case "bundle_id", "persistence_label": return (1...255).contains(value.utf8.count) && value.utf8.allSatisfy { $0 > 0x20 && $0 < 0x7F }
        case "path": return value.hasPrefix("/") && value.utf8.count <= 1024 && !value.contains("\u{0}") && !value.split(separator: "/").contains("..")
        default: return false
        }
    }

    public static func isUUID(_ s: String) -> Bool {
        let u = Array(s.utf8)
        guard u.count == 36 else { return false }
        for (i, c) in u.enumerated() {
            if [8, 13, 18, 23].contains(i) { guard c == 0x2D else { return false } }
            else { guard (0x30...0x39).contains(c) || (0x61...0x66).contains(c) else { return false } }
        }
        return true
    }
}

/// Verifies a signed command envelope from the console. Pure: the caller supplies
/// the clock and the replay check, and records the ID as seen only after acting.
public struct CommandVerifier: Sendable {
    public static let maxEnvelopeBytes = 64 * 1024
    public static let maxTTLMicros: Int64 = 15 * 60 * 1_000_000
    public static let clockSkewMicros: Int64 = 5 * 60 * 1_000_000
    static let payloadKeys: Set<String> = ["v", "type", "command_id", "deployment_id", "device_id", "action", "params", "reason", "issued_at", "not_after", "issuer"]

    public let pin: PinnedActionKey
    public let deviceID: String

    public init(pin: PinnedActionKey, deviceID: String) {
        self.pin = pin
        self.deviceID = deviceID
    }

    public func verify(envelope: Data, nowMicros: Int64, seen: (String) -> Bool) throws -> VerifiedCommand {
        guard envelope.count <= Self.maxEnvelopeBytes, let env = (try? StrictJSON.parse(envelope, maxBytes: Self.maxEnvelopeBytes))?.objectValue,
            Set(env.keys) == ["key_id", "payload", "signature"], let keyID = env["key_id"]?.stringValue,
            let p64 = env["payload"]?.stringValue, let s64 = env["signature"]?.stringValue
        else { throw CommandRejection.malformed }
        guard keyID == pin.keyID else { throw CommandRejection.unknownKey }
        guard let payload = Data(base64Encoded: p64), !payload.isEmpty, let signature = Data(base64Encoded: s64), signature.count == 64
        else { throw CommandRejection.malformed }
        // Signature first: nothing in the payload is trusted before this.
        guard Signatures.verifyEd25519(publicKey: pin.publicKey, signature: signature, message: payload) else { throw CommandRejection.badSignature }

        guard let p = (try? StrictJSON.parse(payload, maxBytes: Self.maxEnvelopeBytes))?.objectValue, Set(p.keys) == Self.payloadKeys,
            p["v"]?.intValue == 1, p["type"]?.stringValue == "hachiman.command",
            let id = p["command_id"]?.stringValue, id.utf8.count == 36,
            let deployment = p["deployment_id"]?.stringValue, let device = p["device_id"]?.stringValue,
            let actionName = p["action"]?.stringValue, let params = p["params"]?.objectValue,
            let issuer = p["issuer"]?.stringValue, issuer.utf8.count <= 64,
            let issuedText = p["issued_at"]?.stringValue, let notAfterText = p["not_after"]?.stringValue,
            let issued = UTCTimestamp.parseMicros(issuedText), let notAfter = UTCTimestamp.parseMicros(notAfterText)
        else { throw CommandRejection.malformed }
        let reason: String?
        switch p["reason"] {
        case .some(.null): reason = nil
        case .some(.string(let r)) where r.utf8.count <= 1024: reason = r
        default: throw CommandRejection.malformed
        }

        guard device == deviceID else { throw CommandRejection.wrongDevice }
        guard deployment == pin.deploymentID else { throw CommandRejection.wrongDeployment }
        guard notAfter > issued, notAfter - issued <= Self.maxTTLMicros else { throw CommandRejection.ttlTooLong }
        guard nowMicros >= issued - Self.clockSkewMicros else { throw CommandRejection.notYetValid }
        guard nowMicros <= notAfter else { throw CommandRejection.expired }
        let action = try ActionValidation.parse(actionName, params)
        guard !seen(id) else { throw CommandRejection.replayed }
        return VerifiedCommand(id: id, action: action, reason: reason, issuer: issuer, issuedAtMicros: issued, notAfterMicros: notAfter)
    }
}
