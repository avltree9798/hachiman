import Foundation
import Testing
import HachimanDomain
import HachimanThreatIntel
@testable import HachimanMobileThreat

private let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
private let now: Int64 = 1_795_773_600_000_000

@Suite("Bundled indicator pack (regression: shipped file was rejected)")
struct BundledPackTests {
    @Test func shippedPackLoadsWithTheProductionLoader() throws {
        let data = try Data(contentsOf: root.appending(path: "Apps/Config/bundled-iocs.json"))
        let pack = try IOCPack.load(data, nowMicros: now)
        #expect(pack.sets["malicious-domains"]?.type == "domain")
        #expect(pack.sets["malicious-domains"]?.entries.isEmpty == false)
    }
}

@Suite("Device integrity")
struct DeviceIntegrityTests {
    @Test func noPasscodeIsHigh() {
        let f = DeviceIntegrity.assess(.init(passcodeSet: false))
        #expect(f.map(\.id) == ["device.no_passcode"] && f[0].severity == .high)
    }

    @Test func oneJailbreakIndicatorIsNotProofOfCompromise() {
        let f = DeviceIntegrity.assess(.init(passcodeSet: true, jailbreakArtefacts: ["/var/jb"]))
        #expect(f.map(\.id) == ["device.integrity_anomaly"] && f[0].severity == .medium)
    }

    @Test func independentIndicatorsRaiseCompromiseFinding() {
        let f = DeviceIntegrity.assess(.init(passcodeSet: true, jailbreakArtefacts: ["/var/jb"], injectedLibraries: ["FridaGadget.dylib"]))
        #expect(f.contains { $0.id == "device.jailbreak_likely" && $0.severity == .critical })
        #expect(f.first { $0.id == "device.jailbreak_likely" }!.detail.contains("FridaGadget.dylib"))
    }

    @Test func instrumentationAloneIsHigh() {
        #expect(DeviceIntegrity.assess(.init(passcodeSet: true, injectedLibraries: ["libfrida-agent.dylib"])).first?.severity == .high)
        #expect(DeviceIntegrity.assess(.init(passcodeSet: true, debuggerAttached: true)).first?.id == "device.debugger_attached")
    }

    @Test func unknownSignalsProduceNoFindingButAreCounted() {
        let s = DeviceIntegrity.Signals(passcodeSet: nil, debuggerAttached: nil)
        #expect(DeviceIntegrity.assess(s).isEmpty)
        #expect(s.unknownCount == 2)
    }

    @Test(arguments: [("MobileSubstrate.dylib", true), ("libellekit.dylib", true), ("frida-agent-64.dylib", true),
                      ("libhooker.dylib", true), ("UIKitCore", false), ("libswiftCore.dylib", false)])
    func libraryClassification(_ name: String, _ suspicious: Bool) {
        #expect(DeviceIntegrity.isInjectionLibrary(path: "/usr/lib/" + name) == suspicious)
    }
}

@Suite("Network threats")
struct NetworkThreatTests {
    @Test func tlsWithoutCertificateTransparencyMeansInterception() {
        // A trusted chain that lacks CT compliance on a public site = a non-public root (MitM proxy or user-installed CA).
        #expect(TLSInterception.verdict(trusted: true, trustResult: [:]) == .interceptionSuspected)
        #expect(TLSInterception.verdict(trusted: true, trustResult: ["TrustCertificateTransparency": true]) == .clean)
        #expect(TLSInterception.verdict(trusted: false, trustResult: [:]) == .untrusted)
    }

    @Test func networkFindings() {
        let f = NetworkRisk.assess(.init(tls: ["www.apple.com": .interceptionSuspected, "www.cloudflare.com": .clean],
                                         proxyConfigured: true, wifi: .open))
        #expect(f.first { $0.id == "network.tls_interception" }?.severity == .critical)
        #expect(f.first { $0.id == "network.tls_interception" }!.detail.contains("www.apple.com"))
        #expect(f.contains { $0.id == "network.proxy" && $0.severity == .medium })
        #expect(f.contains { $0.id == "network.open_wifi" && $0.severity == .medium })
        #expect(NetworkRisk.assess(.init(tls: ["a": .clean], proxyConfigured: false, wifi: .secure)).isEmpty)
    }
}

@Suite("Risk aggregation")
struct RiskTests {
    @Test func overallRiskIsWorstFindingAndNeverClaimsSecure() {
        #expect(RiskSummary(findings: []).level == .noIssuesFound)
        #expect(RiskSummary(findings: []).headline.contains("No issues found"))
        let f = [Finding(id: "a", category: .network, severity: .medium, title: "t", detail: "d", remediation: "r"),
                 Finding(id: "b", category: .device, severity: .critical, title: "t", detail: "d", remediation: "r")]
        let s = RiskSummary(findings: f)
        #expect(s.level == .critical && s.findings.first?.id == "b")  // most severe first
    }
}

@Suite("Safari protection rules")
struct ContentBlockerTests {
    @Test func buildsSubdomainAwareBlockRulesWithoutUnsupportedRegex() throws {
        let data = try ContentBlockerRules.build(domains: ["evil.example", "bad-site.co.uk"])
        let rules = try #require(try JSONSerialization.jsonObject(with: data) as? [[String: Any]])
        #expect(rules.count == 4)
        let filters = rules.compactMap { ($0["trigger"] as? [String: Any])?["url-filter"] as? String }
        #expect(filters.contains(#"^https?://evil\.example[:/]"#))
        #expect(filters.contains(#"^https?://[^/]+\.evil\.example[:/]"#))
        #expect(filters.allSatisfy { !$0.contains("|") && !$0.contains("{") })  // WebKit has no disjunction/quantifier braces
        #expect(rules.allSatisfy { ($0["action"] as? [String: String])?["type"] == "block" })
    }

    @Test func rejectsNonCanonicalDomainsAndEnforcesSafariLimit() {
        #expect(throws: ContentBlockerRules.Error.self) { try ContentBlockerRules.build(domains: ["Evil.Example"]) }
        #expect(throws: ContentBlockerRules.Error.self) { try ContentBlockerRules.build(domains: ["a.b/c"]) }
        let many = (0..<75_001).map { "d\($0).example" }
        #expect(throws: ContentBlockerRules.Error.self) { try ContentBlockerRules.build(domains: many) }
    }

    @Test func emptyListStillProducesAValidRuleFile() throws {
        // Safari rejects an empty rule list; a harmless never-matching rule keeps the extension valid.
        let rules = try JSONSerialization.jsonObject(with: try ContentBlockerRules.build(domains: [])) as? [[String: Any]]
        #expect(rules?.count == 1)
    }
}

@Suite("SMS link protection")
struct SMSTests {
    let pack = try! IOCPack.load(JSONValue.object(["format": "hachiman.iocpack.v1", "sets": ["malicious-domains": [
        "type": "domain", "entries": ["parcel-redelivery.com"], "revoked": [], "provenance": "test", "licence": "CC0-1.0",
        "confidence": "high", "expires_at": "2027-06-01T00:00:00Z"]]]).canonicalData(), nowMicros: now)

    @Test func junksMessagesLinkingToKnownMaliciousDomains() {
        let scanner = MessageLinkScanner(pack: pack, setID: "malicious-domains")
        let v = scanner.classify("Your parcel is held. Pay £1.99: https://track.parcel-redelivery.com/x?id=1")
        #expect(v.verdict == .junk && v.matchedDomain == "parcel-redelivery.com")
        #expect(scanner.classify("Lunch at 1? https://www.apple.com").verdict == .allow)
        #expect(scanner.classify("No links here").verdict == .allow)
    }

    @Test func boundedAndNeverReturnsMessageContent() {
        let scanner = MessageLinkScanner(pack: pack, setID: "malicious-domains")
        let v = scanner.classify(String(repeating: "x ", count: 100_000) + "parcel-redelivery.com")
        #expect(!String(describing: v).contains("x x"))
    }
}
