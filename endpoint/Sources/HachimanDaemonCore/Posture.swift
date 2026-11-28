import Foundation
import HachimanDomain

public enum Toggle: String, Sendable, Equatable { case on, off, unknown }

/// Security-relevant configuration of this Mac. Anything we can't read for sure is `.unknown`.
public struct PostureFacts: Sendable, Equatable {
    public var fileVault: Toggle = .unknown
    public var sip: Toggle = .unknown
    public var gatekeeper: Toggle = .unknown
    public var firewall: Toggle = .unknown
    public var securityUpdates: Toggle = .unknown
    public var remoteLogin: Toggle = .unknown
    public var screenSharing: Toggle = .unknown
    public var guestAccount: Toggle = .unknown
    public var autoLoginUser: Bool = false
    public var osVersion: String = ""
    public var xprotectVersion: String?
    public var adminCount: Int = 0
}

/// Reads posture with fixed commands (absolute paths, fixed arguments, no user input).
public enum PostureProbe {
    public typealias Runner = @Sendable (String, [String]) -> (Int32, String)?

    static func toggle(_ out: (Int32, String)?, on: String, off: String) -> Toggle {
        guard let (_, text) = out else { return .unknown }
        let t = text.lowercased()
        if t.contains(off) { return .off }
        if t.contains(on) { return .on }
        return .unknown
    }

    public static func collect(run: Runner, defaults: [String: Any], loginWindow: [String: Any], osVersion: String, xprotect: String?,
                               admins: [String]) -> PostureFacts {
        var f = PostureFacts()
        if let (_, out) = run("/usr/bin/fdesetup", ["isactive"]) {
            let t = out.trimmingCharacters(in: .whitespacesAndNewlines)
            f.fileVault = t == "true" ? .on : t == "false" ? .off : .unknown
        }
        f.sip = toggle(run("/usr/bin/csrutil", ["status"]), on: "status: enabled.", off: "status: disabled.")
        f.gatekeeper = toggle(run("/usr/sbin/spctl", ["--status"]), on: "assessments enabled", off: "assessments disabled")
        if let (_, out) = run("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"]),
            let m = out.firstMatch(of: /\(State = (\d)\)/), let state = Int(m.1)
        {
            f.firewall = state == 0 ? .off : .on  // 1 = on, 2 = block all incoming (still on)
        }
        if let (_, out) = run("/bin/launchctl", ["print-disabled", "system"]) {
            // Listed only when changed from the default (off): "=> enabled" means switched on.
            f.remoteLogin = out.contains("\"com.openssh.sshd\" => enabled") ? .on : .off
            f.screenSharing = out.contains("\"com.apple.screensharing\" => enabled") ? .on : .off
        }
        if let crit = (defaults["CriticalUpdateInstall"] as? NSNumber)?.intValue {
            let config = (defaults["ConfigDataInstall"] as? NSNumber)?.intValue ?? crit
            f.securityUpdates = crit == 1 && config == 1 ? .on : .off
        }
        if let g = (loginWindow["GuestEnabled"] as? NSNumber)?.intValue { f.guestAccount = g == 1 ? .on : .off }
        f.autoLoginUser = (loginWindow["autoLoginUser"] as? String).map { !$0.isEmpty } ?? false
        f.osVersion = String(osVersion.prefix(32))
        f.xprotectVersion = xprotect.map { String($0.prefix(32)) }
        f.adminCount = admins.filter { $0 != "root" }.count
        return f
    }

    /// Runs a fixed command with a timeout; nil if it can't run or times out.
    public static let system: Runner = { exe, args in
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        p.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = out
        do { try p.run() } catch { return nil }
        let deadline = Date().addingTimeInterval(10)
        while p.isRunning && Date() < deadline { usleep(20_000) }
        if p.isRunning { p.terminate(); return nil }
        let data = out.fileHandleForReading.readDataToEndOfFile().prefix(64 * 1024)
        return (p.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    public static func collectLive() -> PostureFacts {
        let su = NSDictionary(contentsOfFile: "/Library/Preferences/com.apple.SoftwareUpdate.plist") as? [String: Any] ?? [:]
        let lw = NSDictionary(contentsOfFile: "/Library/Preferences/com.apple.loginwindow.plist") as? [String: Any] ?? [:]
        let xp = (NSDictionary(contentsOfFile: "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist") as? [String: Any])?["CFBundleShortVersionString"] as? String
        var admins: [String] = []
        if let (_, out) = system("/usr/bin/dscl", [".", "-read", "/Groups/admin", "GroupMembership"]), let line = out.split(separator: "\n").first {
            admins = line.split(separator: " ").dropFirst().map(String.init)
        }
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return collect(run: system, defaults: su, loginWindow: lw, osVersion: "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)",
                       xprotect: xp, admins: admins)
    }
}

public struct PostureFinding: Sendable, Equatable {
    public let id: String
    public let severity: Severity
}

public enum MacPosture {
    public static func assess(_ f: PostureFacts) -> [PostureFinding] {
        var out: [PostureFinding] = []
        if f.sip == .off { out.append(.init(id: "mac.sip_disabled", severity: .critical)) }
        if f.fileVault == .off { out.append(.init(id: "mac.filevault_off", severity: .high)) }
        if f.gatekeeper == .off { out.append(.init(id: "mac.gatekeeper_off", severity: .high)) }
        if f.autoLoginUser { out.append(.init(id: "mac.auto_login", severity: .high)) }
        if f.firewall == .off { out.append(.init(id: "mac.firewall_off", severity: .medium)) }
        if f.securityUpdates == .off { out.append(.init(id: "mac.security_updates_off", severity: .medium)) }
        if f.remoteLogin == .on { out.append(.init(id: "mac.remote_login_on", severity: .medium)) }
        if f.screenSharing == .on { out.append(.init(id: "mac.screen_sharing_on", severity: .low)) }
        if f.guestAccount == .on { out.append(.init(id: "mac.guest_account_on", severity: .low)) }
        return out
    }

    /// Heartbeat `posture` map: risk level, one key per finding (value = severity), and the raw facts.
    public static func report(_ f: PostureFacts) -> [String: JSONValue] {
        let findings = assess(f)
        let level = findings.map(\.severity).max().map(\.rawValue) ?? "no_issues_found"
        var m: [String: JSONValue] = ["risk_level": .string(level), "findings": .int(Int64(findings.count))]
        for x in findings { m[x.id] = .string(x.severity.rawValue) }
        m["posture.filevault"] = .string(f.fileVault.rawValue)
        m["posture.sip"] = .string(f.sip.rawValue)
        m["posture.gatekeeper"] = .string(f.gatekeeper.rawValue)
        m["posture.firewall"] = .string(f.firewall.rawValue)
        m["posture.security_updates"] = .string(f.securityUpdates.rawValue)
        m["posture.remote_login"] = .string(f.remoteLogin.rawValue)
        m["posture.screen_sharing"] = .string(f.screenSharing.rawValue)
        m["posture.guest_account"] = .string(f.guestAccount.rawValue)
        m["posture.admin_users"] = .int(Int64(f.adminCount))
        m["posture.os_version"] = .string(f.osVersion)
        if let x = f.xprotectVersion { m["posture.xprotect_version"] = .string(x) }
        return m
    }
}
