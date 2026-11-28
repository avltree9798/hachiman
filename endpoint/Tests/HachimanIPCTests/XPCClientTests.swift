import Foundation
import Testing
@testable import HachimanIPC

@Suite("XPC client hardening")
struct XPCClientTests {
    @Test func clientLooksUpPrivilegedServiceAndPinsDaemonIdentity() throws {
        let cfg = try XPCClientConfiguration(service: XPCServices.ui, teamID: "ABCDE12345")
        // .privileged: only services in the system domain (installed by root) are found,
        // so a per-user LaunchAgent can't squat the name.
        #expect(cfg.options.contains(.privileged))
        #expect(cfg.serviceName == "uk.co.avltree9798.hachiman.daemon.ui")
        #expect(cfg.requirement == #"anchor apple generic and identifier "uk.co.avltree9798.hachiman.daemon" and certificate leaf[subject.OU] = "ABCDE12345""#)
    }

    @Test(arguments: [nil, "", "short", "ABCDE12345\" or true", "abcde12345"] as [String?])
    func failsClosedWithoutAValidTeamID(_ team: String?) {
        #expect(throws: IPCError.self) { try XPCClientConfiguration(service: XPCServices.ui, teamID: team) }
    }

    @Test func onlyKnownServicesAreAllowed() {
        #expect(throws: IPCError.self) { try XPCClientConfiguration(service: "com.evil.service", teamID: "ABCDE12345") }
        #expect((try? XPCClientConfiguration(service: XPCServices.sensor, teamID: "ABCDE12345")) != nil)
    }

    @Test func connectionIsConfiguredWithRequirementAndInterface() throws {
        let cfg = try XPCClientConfiguration(service: XPCServices.ui, teamID: "ABCDE12345")
        let conn = cfg.makeConnection()
        #expect(conn.serviceName == XPCServices.ui)
        #expect(conn.remoteObjectInterface != nil)
        conn.invalidate()
    }

    @Test func teamIDIsReadFromBundleInfoOnly() {
        #expect(XPCClientConfiguration.bundleTeamID(info: ["HachimanTeamID": "ABCDE12345"]) == "ABCDE12345")
        #expect(XPCClientConfiguration.bundleTeamID(info: [:]) == nil)
        #expect(XPCClientConfiguration.bundleTeamID(info: ["HachimanTeamID": 42]) == nil)
    }
}
