import Foundation
import Testing
import HachimanDomain
@testable import HachimanDaemonCore

@Suite("macOS posture")
struct MacPostureTests {
    /// Outputs captured from a real macOS 27 Mac.
    let real: [String: (Int32, String)] = [
        "/usr/bin/fdesetup isactive": (0, "true\n"),
        "/usr/bin/csrutil status": (0, "System Integrity Protection status: enabled.\n"),
        "/usr/sbin/spctl --status": (0, "assessments enabled\n"),
        "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate": (0, "Firewall is enabled. (State = 1)\n"),
        "/bin/launchctl print-disabled system": (0, "disabled services = {\n\t\"com.apple.ftpd\" => disabled\n}\n"),
    ]

    func run(_ table: [String: (Int32, String)]) -> PostureProbe.Runner {
        { exe, args in table[([exe] + args).joined(separator: " ")] }
    }

    @Test func parsesASecureMac() {
        let f = PostureProbe.collect(run: run(real), defaults: ["CriticalUpdateInstall": 1, "ConfigDataInstall": 1, "AutomaticDownload": 1],
                                     loginWindow: ["GuestEnabled": 0], osVersion: "27.2.1", xprotect: "5377", admins: ["root", "avltree9798"])
        #expect(f.fileVault == .on && f.sip == .on && f.gatekeeper == .on && f.firewall == .on)
        #expect(f.remoteLogin == .off && f.screenSharing == .off && f.securityUpdates == .on && f.guestAccount == .off)
        #expect(MacPosture.assess(f).isEmpty)
    }

    @Test func flagsEachWeakness() {
        var t = real
        t["/usr/bin/fdesetup isactive"] = (1, "false\n")
        t["/usr/bin/csrutil status"] = (0, "System Integrity Protection status: disabled.\n")
        t["/usr/sbin/spctl --status"] = (0, "assessments disabled\n")
        t["/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"] = (0, "Firewall is disabled. (State = 0)\n")
        t["/bin/launchctl print-disabled system"] = (0, "disabled services = {\n\t\"com.openssh.sshd\" => enabled\n\t\"com.apple.screensharing\" => enabled\n}\n")
        let f = PostureProbe.collect(run: run(t), defaults: ["CriticalUpdateInstall": 0], loginWindow: ["GuestEnabled": 1, "autoLoginUser": "bob"],
                                     osVersion: "27.2.1", xprotect: "5377", admins: ["root", "a", "b", "c"])
        let ids = Dictionary(uniqueKeysWithValues: MacPosture.assess(f).map { ($0.id, $0.severity) })
        #expect(ids == [
            "mac.sip_disabled": .critical, "mac.filevault_off": .high, "mac.gatekeeper_off": .high, "mac.auto_login": .high,
            "mac.firewall_off": .medium, "mac.security_updates_off": .medium, "mac.remote_login_on": .medium,
            "mac.screen_sharing_on": .low, "mac.guest_account_on": .low,
        ])
    }

    @Test func unexpectedOutputIsUnknownNeverSecure() {
        let f = PostureProbe.collect(run: run(["/usr/bin/csrutil status": (0, "something new\n")]), defaults: [:], loginWindow: [:],
                                     osVersion: "27", xprotect: nil, admins: [])
        #expect(f.sip == .unknown && f.fileVault == .unknown && f.firewall == .unknown && f.securityUpdates == .unknown)
        #expect(MacPosture.assess(f).isEmpty)  // unknown is reported as a fact, not a finding
        #expect(MacPosture.report(f)["posture.sip"] == "unknown")
    }

    @Test func heartbeatPostureMapFitsTheServerSchema() {
        let f = PostureProbe.collect(run: run(real), defaults: [:], loginWindow: [:], osVersion: "27.2.1", xprotect: "5377", admins: ["root"])
        let m = MacPosture.report(f)
        #expect(m["risk_level"] != nil && m.count <= 64)
        for (k, v) in m {
            #expect(k.wholeMatch(of: /[a-z0-9_.]{1,64}/) != nil, "\(k)")
            if case .string(let s) = v { #expect(s.count <= 64) }
        }
    }
}

@Suite("macOS posture: firewall states")
struct FirewallStateTests {
    @Test(arguments: [("Firewall is enabled. (State = 1)", Toggle.on), ("Firewall is blocking all non-essential incoming connections. (State = 2)", .on),
                      ("Firewall is disabled. (State = 0)", .off), ("garbage", .unknown)])
    func parsesState(output: String, expected: Toggle) {
        let f = PostureProbe.collect(run: { exe, _ in exe.hasSuffix("socketfilterfw") ? (0, output) : nil }, defaults: [:], loginWindow: [:],
                                     osVersion: "27", xprotect: nil, admins: [])
        #expect(f.firewall == expected)
    }
}
