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
        for (name, limit) in [("safari-rules.json", 150_000), ("adblock-rules.json", 150_000)] {
            let data = try Data(contentsOf: Self.config.appending(path: name))
            let rules = try JSONSerialization.jsonObject(with: data) as! [Any]
            #expect(!rules.isEmpty && rules.count <= limit, "\(name): \(rules.count) rules")
            #expect(await compiles(data, id: "hm-test-\(name)"), "\(name) must compile in WebKit")
            #expect(!String(decoding: data, as: UTF8.self).contains("+js("), "\(name) contains scriptlets Safari can't run")
        }
    }

    /// Regression: the source ad list had ".*[::].*" (meant as the IPv6 address [::]),
    /// which matches every URL containing a colon and blocked all browsing.
    @Test func adListNeverBlocksOrdinarySitesEverywhere() throws {
        let probes = ["https://www.apple.com/", "https://en.wikipedia.org/wiki/Special:Random", "https://www.bbc.co.uk/news",
                      "https://github.com/", "https://www.google.com/search?q=weather", "https://example.com:8443/a/1/index.html",
                      "https://cdn.jsdelivr.net/npm/react@18.3.1/umd/react.production.min.js", "https://www.youtube.com/watch?v=jNQXAC9IVRw"]
        let roots: Set<String> = ["html", "body", "*", "main", "div", "head", "article", "section"]
        let rules = try JSONSerialization.jsonObject(with: Data(contentsOf: Self.config.appending(path: "adblock-rules.json"))) as! [[String: Any]]
        var offenders: [String] = []
        for r in rules {
            let t = r["trigger"] as! [String: Any], a = r["action"] as! [String: Any]
            if t["if-domain"] != nil || t["if-top-url"] != nil { continue }
            let f = t["url-filter"] as? String ?? ""
            if a["type"] as? String == "css-display-none", let sel = a["selector"] as? String,
                sel.split(separator: ",").contains(where: { roots.contains($0.trimmingCharacters(in: .whitespaces).lowercased()) }) {
                offenders.append("hide \(sel) on \(f)")
            }
            guard a["type"] as? String == "block", let re = try? NSRegularExpression(pattern: f, options: [.caseInsensitive]) else { continue }
            if let hit = probes.first(where: { re.firstMatch(in: $0, range: NSRange($0.startIndex..., in: $0)) != nil }) { offenders.append("\(f) blocks \(hit)") }
        }
        #expect(offenders.isEmpty, "\(offenders.prefix(10))")
    }
}
