import Foundation
import Testing
import WebKit
@testable import HachimanMobileThreat

/// The Safari lists we ship must compile in WebKit: Safari compiles a list
/// all-or-nothing, so one unsupported rule silently disables the whole extension.
@Suite("Shipped Safari content-blocker lists", .serialized)
struct SafariListsTests {
    static let config = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appending(path: "Apps/Config")
    /// The ad list to upload in the dashboard (phones download it from the console).
    static let adList = config.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appending(path: "rules/adblock/cleaned.json")

    @MainActor func compiles(_ data: Data, id: String) async -> Bool {
        await withCheckedContinuation { c in
            WKContentRuleListStore.default().compileContentRuleList(forIdentifier: id, encodedContentRuleList: String(decoding: data, as: UTF8.self)) { l, _ in
                c.resume(returning: l != nil)
            }
        }
    }

    /// Security fallback = exactly what the app generates from the bundled threat data.
    static func expectedFallback() throws -> Data {
        let pack = try JSONSerialization.jsonObject(with: Data(contentsOf: config.appending(path: "bundled-iocs.json"))) as! [String: Any]
        let set = (pack["sets"] as! [String: Any])["malicious-domains"] as! [String: Any]
        return try ContentBlockerRules.build(domains: set["entries"] as! [String])
    }

    @Test func securityFallbackIsGeneratedFromTheBundledThreatData() throws {
        let path = Self.config.appending(path: "safari-rules.json")
        if ProcessInfo.processInfo.environment["HACHIMAN_WRITE_FIXTURES"] == "1" { try Self.expectedFallback().write(to: path) }
        #expect(try Data(contentsOf: path) == Self.expectedFallback(), "run with HACHIMAN_WRITE_FIXTURES=1 to regenerate")
    }

    @Test @MainActor func bothListsCompileInWebKit() async throws {
        for (name, limit) in [("safari-rules.json", 150_000), ("cleaned.json", 150_000)] {
            let data = try Data(contentsOf: name == "cleaned.json" ? Self.adList : Self.config.appending(path: name))
            let rules = try JSONSerialization.jsonObject(with: data) as! [Any]
            #expect(!rules.isEmpty && rules.count <= limit, "\(name): \(rules.count) rules")
            #expect(await compiles(data, id: "hm-test-\(name)"), "\(name) must compile in WebKit")
            #expect(!String(decoding: data, as: UTF8.self).contains("+js("), "\(name) contains scriptlets Safari can't run")
        }
    }

    /// Regression: the source ad list had ".*[::].*" (meant as the IPv6 address [::]),
    /// which matches every URL containing a colon and blocked all browsing.
    @Test func adListPassesThePhonesSafetyCheck() throws {
        #expect(try AdListSafety.check(Data(contentsOf: Self.adList)) > 20_000)
    }

    @Test func safetyCheckRefusesListsThatBreakBrowsing() throws {
        func list(_ r: String) -> Data { Data(r.utf8) }
        #expect(throws: AdListSafety.Problem.self) { try AdListSafety.check(list(#"[{"trigger":{"url-filter":".*[::].*"},"action":{"type":"block"}}]"#)) }
        #expect(throws: AdListSafety.Problem.self) { try AdListSafety.check(list(#"[{"trigger":{"url-filter":".*"},"action":{"type":"css-display-none","selector":"body"}}]"#)) }
        #expect(throws: AdListSafety.Problem.notAList) { try AdListSafety.check(list("{}")) }
        // Scoped to one site, or matching only ad hosts: fine.
        #expect(try AdListSafety.check(list(#"[{"trigger":{"url-filter":".*","if-domain":["*ads.example"]},"action":{"type":"block"}},{"trigger":{"url-filter":"doubleclick\\.net"},"action":{"type":"block"}}]"#)) == 2)
    }
}
