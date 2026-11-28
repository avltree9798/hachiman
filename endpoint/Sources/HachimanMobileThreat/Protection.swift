import Foundation
import HachimanDomain
import HachimanThreatIntel

/// Safari content-blocker rules from signed malicious-domain indicators.
/// WebKit's regex subset has no disjunction or brace quantifiers, so each
/// domain gets two rules: exact host, and any subdomain.
public enum ContentBlockerRules {
    public struct Error: Swift.Error, Equatable { public let reason: String }
    public static let maxRules = 150_000  // Safari limit per content blocker

    public static func build(domains: [String]) throws -> Data {
        var rules: [[String: Any]] = []
        for d in Set(domains).sorted() {
            guard URLCanonicaliser.isCanonicalHostname(d) else { throw Error(reason: "non-canonical domain: \(d)") }
            let escaped = d.replacingOccurrences(of: ".", with: "\\.")
            for filter in ["^https?://\(escaped)[:/]", "^https?://[^/]+\\.\(escaped)[:/]"] {
                rules.append(["trigger": ["url-filter": filter], "action": ["type": "block"]])
            }
        }
        guard rules.count <= maxRules else { throw Error(reason: "too many domains for one Safari content blocker") }
        if rules.isEmpty {
            // Safari rejects an empty list; this rule can never match a real URL.
            rules.append(["trigger": ["url-filter": "^hachiman-noop:"], "action": ["type": "block"]])
        }
        return try JSONSerialization.data(withJSONObject: rules, options: [.sortedKeys])
    }
}

/// On-device smishing check for the SMS Message Filter extension. Only
/// hostnames are extracted. Message text is never stored, logged or returned.
public struct MessageLinkScanner: Sendable {
    public enum Verdict: String, Sendable { case allow, junk }
    public struct Result: Sendable, Equatable, CustomStringConvertible {
        public let verdict: Verdict
        public let matchedDomain: String?
        public var description: String { "MessageLinkScanner.Result(\(verdict.rawValue), \(matchedDomain ?? "-"))" }
    }

    static let maxScannedCharacters = 4096
    static let maxLinks = 20
    let checker: URLChecker

    public init(pack: IOCPack, setID: String) { checker = URLChecker(pack: pack, setID: setID) }

    public func classify(_ text: String) -> Result {
        let bounded = String(text.prefix(Self.maxScannedCharacters))
        guard let detector = try? NSDataDetector(types: NSTextCheckingResult.CheckingType.link.rawValue) else {
            return Result(verdict: .allow, matchedDomain: nil)
        }
        let matches = detector.matches(in: bounded, range: NSRange(bounded.startIndex..., in: bounded)).prefix(Self.maxLinks)
        for m in matches {
            guard let url = m.url, url.scheme == "http" || url.scheme == "https" else { continue }
            let r = checker.check(url.absoluteString)
            if r.verdict == .match { return Result(verdict: .junk, matchedDomain: r.matchedIndicator) }
        }
        return Result(verdict: .allow, matchedDomain: nil)
    }
}
