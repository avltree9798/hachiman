import Foundation
import Testing
import HachimanDomain
@testable import HachimanMobileThreat

@Suite("Fleet heartbeat for iOS")
struct FleetReportTests {
    let findings = [
        Finding(id: "network.tls_interception", category: .network, severity: .critical, title: "t", detail: "d", remediation: "r"),
        Finding(id: "device.no_passcode", category: .device, severity: .high, title: "t", detail: "d", remediation: "r"),
    ]

    @Test func heartbeatMatchesCloudSchema() throws {
        let hb = FleetReport.heartbeat(summary: RiskSummary(findings: findings), safariProtectionOn: true, wifiCheck: false,
                                       osVersion: "26.1", agentVersion: "1.0.0", scannedAtMicros: 1_795_773_600_000_000)
        let o = try #require(hb.objectValue)
        #expect(o["schema_version"] == .int(1) && o["platform"] == "ios")
        #expect(o["protection_status"] == "degraded")
        #expect(o["reason_codes"]?.arrayValue == [.string("network.tls_interception"), .string("device.no_passcode")])
        #expect(o["posture"]?["risk_level"] == "critical")
        #expect(o["coverage"]?["web.safari"] == "on" && o["coverage"]?["network.wifi"] == "off")
        #expect(o["permission"] == nil)  // the macOS FDA requirement never applies to iOS
        // Cloud limits: keys [a-z0-9_.]{1,64}, coverage values ≤ 32 chars, posture values ≤ 64, ≤ 16 reasons.
        let keyOK: (String) -> Bool = { k in !k.isEmpty && k.count <= 64 && k.allSatisfy { $0.isLowercase || $0.isNumber || $0 == "_" || $0 == "." } }
        for (k, v) in o["coverage"]!.objectValue! { #expect(keyOK(k) && (v.stringValue?.count ?? 99) <= 32) }
        for (k, v) in o["posture"]!.objectValue! { #expect(keyOK(k)); if let s = v.stringValue { #expect(s.count <= 64) } }
    }

    @Test func cleanDeviceReportsProtectedAndCapsReasons() {
        let clean = FleetReport.heartbeat(summary: RiskSummary(findings: []), safariProtectionOn: nil, wifiCheck: true,
                                          osVersion: "26.1", agentVersion: "1.0.0", scannedAtMicros: 0)
        #expect(clean["protection_status"] == "protected" && clean["coverage"]?["web.safari"] == "unknown")
        let many = (0..<30).map { Finding(id: "device.f\($0)", category: .device, severity: .low, title: "", detail: "", remediation: "") }
        let hb = FleetReport.heartbeat(summary: RiskSummary(findings: many), safariProtectionOn: true, wifiCheck: true,
                                       osVersion: "26.1", agentVersion: "1.0.0", scannedAtMicros: 0)
        #expect((hb["reason_codes"]?.arrayValue?.count ?? 0) <= 16)
    }

    @Test(arguments: ["https://hachiman.avltree9798.co.uk", "https://hachiman.avltree9798.co.uk/"])
    func acceptsHTTPSConsoleURL(_ s: String) throws {
        #expect(try FleetReport.consoleURL(s).absoluteString == "https://hachiman.avltree9798.co.uk")
    }

    @Test(arguments: ["http://hachiman.avltree9798.co.uk", "https://user:pw@host.example", "https://host.example/path", "ftp://x", "", "https://"])
    func rejectsUnsafeConsoleURLs(_ s: String) {
        #expect(throws: FleetReport.Error.self) { try FleetReport.consoleURL(s) }
    }
}
