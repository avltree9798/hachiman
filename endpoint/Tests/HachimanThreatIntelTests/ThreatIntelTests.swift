import Foundation
import Testing
import HachimanDomain
@testable import HachimanThreatIntel

let now: Int64 = 1_795_773_600_000_000

func pack(_ sets: [String: JSONValue]) -> Data { JSONValue.object(["format": "hachiman.iocpack.v1", "sets": .object(sets)]).canonicalData() }

func set(_ type: String, _ entries: [String], expires: String = "2027-01-01T00:00:00Z", revoked: [String] = []) -> JSONValue {
    ["type": .string(type), "entries": .array(entries.map(JSONValue.string)), "revoked": .array(revoked.map(JSONValue.string)),
     "provenance": "reviewed-sample-analysis", "licence": "CC-BY-4.0", "confidence": "high", "expires_at": .string(expires)]
}

@Suite("IOC packs (REQ-DET-005/010)")
struct IOCPackTests {
    let sha = String(repeating: "1f", count: 32)
    @Test func loadsTypedSetsAndAppliesRevocation() throws {
        let p = try IOCPack.load(pack(["exec-sha256": set("sha256", [sha, String(repeating: "2e", count: 32)], revoked: [sha]),
                                       "bad-domains": set("domain", ["evil.example", "xn--bcher-kva.example"])]), nowMicros: now)
        #expect(p.sets["exec-sha256"]?.entries == [String(repeating: "2e", count: 32)])
        #expect(p.sets["bad-domains"]?.entries.contains("evil.example") == true)
        #expect(p.stale.isEmpty)
    }

    @Test(arguments: [
        ("sha256", "ABC"), ("sha256", String(repeating: "A", count: 64)), ("cdhash", String(repeating: "0", count: 40)),
        ("domain", "Evil.Example"), ("domain", "-bad.example"), ("domain", "a..b"), ("domain", "ünïcode.example"),
        ("domain", String(repeating: "a", count: 64) + ".example"), ("md5", "abc"),
    ])
    func rejectsInvalidEntries(_ type: String, _ entry: String) {
        #expect(throws: IOCPack.Error.self) { try IOCPack.load(pack(["s": set(type, [entry])]), nowMicros: now) }
    }

    @Test func rejectsFixtureDigestsAndOversizedPacks() {
        #expect(throws: IOCPack.Error.self) { try IOCPack.load(pack(["s": set("sha256", [String(repeating: "a", count: 64)])]), nowMicros: now) }
        let many = (0..<100_001).map { String(format: "%064x", $0) }
        #expect(throws: IOCPack.Error.self) { try IOCPack.load(pack(["s": set("sha256", many)]), nowMicros: now) }
    }

    @Test func expiredSetIsReportedStaleButRetained() throws {
        let p = try IOCPack.load(pack(["old": set("sha256", [sha], expires: "2026-01-01T00:00:00Z")]), nowMicros: now)
        #expect(p.stale == ["old"])
        #expect(p.sets["old"] != nil)  // local rules continue with stale warning (REQ-DET-010)
    }
}

@Suite("Explicit URL checks (MOB-001)")
struct URLCheckTests {
    @Test(arguments: [
        ("https://Login.Evil.Example./path?q=secret#frag", "login.evil.example"),
        ("http://evil.example:8443", "evil.example"),
        ("evil.example", "evil.example"),
        ("  https://evil.example/  ", "evil.example"),
        ("https://user:pass@evil.example/", "evil.example"),
        ("https://xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("https://bücher.example", "xn--bcher-kva.example"),  // OS IDNA conversion
    ])
    func canonicalisesHostnameOnly(_ input: String, _ host: String) {
        #expect(URLCanonicaliser.hostname(input) == .host(host))
    }

    @Test(arguments: ["javascript:alert(1)", "file:///etc/passwd", "ftp://evil.example", "", "https://", "https://exa mple.com",
                      "https://127.0.0.1/", "https://[::1]/", "https://" + String(repeating: "a.", count: 130) + "com", "data:text/html,x"])
    func rejectsUnsupported(_ input: String) {
        if case .host = URLCanonicaliser.hostname(input) { Issue.record("should not yield a hostname: \(input)") }
    }

    @Test func checkerReportsMatchUnknownAndNeverStoresPathOrQuery() throws {
        let p = try IOCPack.load(pack(["bad-domains": set("domain", ["evil.example"])]), nowMicros: now)
        let checker = URLChecker(pack: p, setID: "bad-domains")
        let hit = checker.check("https://a.evil.example/login?token=SECRET")
        #expect(hit.verdict == .match && hit.hostname == "a.evil.example")
        #expect(!String(describing: hit).contains("SECRET"))
        #expect(checker.check("https://good.example").verdict == .noMatch)
        #expect(checker.check("https://exa mple.com").verdict == .unsupported)
        #expect(URLChecker(pack: p, setID: "missing").check("https://evil.example").verdict == .unknown)
    }
}

@Test func packBuiltByThePublisherLoadsOnDevice() throws {
    let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().appending(path: "rules/fixtures/intel/iocs.json")
    let p = try IOCPack.load(Data(contentsOf: url), nowMicros: UTCTimestamp.parseMicros("2026-11-29T00:00:00Z")!)
    #expect(p.sets["malicious-domains"]?.entries == ["two.example", "evil.000webhostapp.com"])
    #expect(p.stale.isEmpty)
}
