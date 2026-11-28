import Foundation

/// Checks an ad-blocking rule list before the phone installs it. Safari compiles the
/// list itself; this catches rules that compile fine but would break browsing: a
/// site-wide block whose pattern matches ordinary pages (the original list had
/// ".*[::].*", which matches any URL containing a colon) or hiding a page's body.
public enum AdListSafety {
    public static let maxRules = 150_000
    public static let probeURLs = [
        "https://www.apple.com/", "https://en.wikipedia.org/wiki/Special:Random", "https://www.bbc.co.uk/news",
        "https://github.com/avltree9798/hachiman", "https://www.google.com/search?q=weather+london",
        "https://cdn.jsdelivr.net/npm/react@18.3.1/umd/react.production.min.js", "https://fonts.googleapis.com/css2?family=Inter:wght@400;700",
        "https://www.youtube.com/watch?v=jNQXAC9IVRw", "https://example.com:8443/path/1/index.html", "https://news.ycombinator.com/item?id=1",
    ]
    static let rootSelectors: Set<String> = ["html", "body", "*", "main", "div", "#root", "#app", "#__next", "head", "article", "section"]

    public enum Problem: Error, Equatable, CustomStringConvertible {
        case notAList, tooManyRules(Int), scriptlets, breaksOrdinarySites([String])
        public var description: String {
            switch self {
            case .notAList: "not a Safari content-blocker list"
            case .tooManyRules(let n): "\(n) rules (Safari allows 150,000)"
            case .scriptlets: "contains +js scriptlets Safari can't run"
            case .breaksOrdinarySites(let r): "\(r.count) rule\(r.count == 1 ? "" : "s") would block ordinary sites"
            }
        }
    }

    /// Returns the rule count, or throws the first problem found.
    public static func check(_ data: Data) throws -> Int {
        guard let rules = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]], !rules.isEmpty else { throw Problem.notAList }
        guard rules.count <= maxRules else { throw Problem.tooManyRules(rules.count) }
        if String(decoding: data, as: UTF8.self).contains("+js(") { throw Problem.scriptlets }
        let bad = rules.compactMap(offence)
        if !bad.isEmpty { throw Problem.breaksOrdinarySites(Array(bad.prefix(10))) }
        return rules.count
    }

    /// A description of why a rule is unsafe, or nil.
    public static func offence(_ r: [String: Any]) -> String? {
        guard let t = r["trigger"] as? [String: Any], let a = r["action"] as? [String: Any], let type = a["type"] as? String else {
            return "malformed rule"
        }
        if t["if-domain"] != nil || t["if-top-url"] != nil { return nil }  // limited to particular sites
        let filter = t["url-filter"] as? String ?? ""
        if type == "css-display-none", let sel = a["selector"] as? String,
            sel.split(separator: ",").contains(where: { rootSelectors.contains($0.trimmingCharacters(in: .whitespaces).lowercased()) }) {
            return "hides \(sel) on \(filter)"
        }
        guard type == "block" else { return nil }
        let caseSensitive = t["url-filter-is-case-sensitive"] as? Bool ?? false
        guard let re = try? NSRegularExpression(pattern: filter, options: caseSensitive ? [] : [.caseInsensitive]) else { return nil }
        return probeURLs.first { re.firstMatch(in: $0, range: NSRange($0.startIndex..., in: $0)) != nil }.map { "\(filter) blocks \($0)" }
    }
}
