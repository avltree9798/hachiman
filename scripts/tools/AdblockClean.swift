// Builds a Safari content-blocker list from a source list, keeping only rules
// WebKit actually accepts (each compiled on its own), then verifies the whole
// output compiles. Safari compiles a list all-or-nothing, so one bad rule (a
// uBlock "+js(...)" scriptlet, an unsupported regex) would otherwise disable it all.
//
//   swiftc -O scripts/tools/AdblockClean.swift -o /tmp/adblock-clean
//   /tmp/adblock-clean rules/adblock/source.json endpoint/Apps/Config/adblock-rules.json
import Foundation
import WebKit

let maxRules = 150_000  // Safari's limit per content blocker

/// Ordinary pages and resources no ad rule should ever block. A rule that matches any
/// of them without being limited to particular sites would break browsing everywhere
/// (the source list had ".*[::].*", which matches every URL containing a colon).
let probeURLs = [
    "https://www.apple.com/", "https://en.wikipedia.org/wiki/Special:Random", "https://www.bbc.co.uk/news",
    "https://github.com/avltree9798/hachiman", "https://www.google.com/search?q=weather+london",
    "https://cdn.jsdelivr.net/npm/react@18.3.1/umd/react.production.min.js", "https://fonts.googleapis.com/css2?family=Inter:wght@400;700",
    "https://www.youtube.com/watch?v=jNQXAC9IVRw", "https://example.com:8443/path/1/index.html", "https://news.ycombinator.com/item?id=1",
]
let rootSelectors: Set<String> = ["html", "body", "*", "main", "div", "#root", "#app", "#__next", "head", "article", "section"]

/// True when a rule applies everywhere and would hide or block ordinary content.
func overBroad(_ r: [String: Any]) -> Bool {
    guard let t = r["trigger"] as? [String: Any], let a = r["action"] as? [String: Any], let type = a["type"] as? String else { return false }
    if t["if-domain"] != nil || t["if-top-url"] != nil { return false }  // limited to particular sites
    if type == "css-display-none", let sel = a["selector"] as? String {
        return sel.split(separator: ",").contains { rootSelectors.contains($0.trimmingCharacters(in: .whitespaces).lowercased()) }
    }
    guard type == "block", let f = t["url-filter"] as? String else { return false }
    let caseSensitive = t["url-filter-is-case-sensitive"] as? Bool ?? false
    guard let re = try? NSRegularExpression(pattern: f, options: caseSensitive ? [] : [.caseInsensitive]) else { return false }
    return probeURLs.contains { re.firstMatch(in: $0, range: NSRange($0.startIndex..., in: $0)) != nil }
}

@MainActor func compiles(_ json: String, id: String) async -> Bool {
    await withCheckedContinuation { c in
        WKContentRuleListStore.default().compileContentRuleList(forIdentifier: id, encodedContentRuleList: json) { list, _ in
            c.resume(returning: list != nil)
        }
    }
}

func encode(_ rules: [Any]) -> String {
    String(decoding: try! JSONSerialization.data(withJSONObject: rules, options: [.sortedKeys]), as: UTF8.self)
}

Task { @MainActor in
    let args = CommandLine.arguments
    guard args.count == 3, let data = FileManager.default.contents(atPath: args[1]),
        let source = (try? JSONSerialization.jsonObject(with: data)) as? [Any]
    else {
        FileHandle.standardError.write(Data("usage: adblock-clean SOURCE.json OUTPUT.json\n".utf8)); exit(64)
    }
    var kept: [Any] = []
    var dropped: [String: Int] = [:]
    for (i, rule) in source.enumerated() {
        guard let r = rule as? [String: Any], let action = r["action"] as? [String: Any] else { dropped["malformed", default: 0] += 1; continue }
        if let sel = action["selector"] as? String, sel.contains("+js(") { dropped["scriptlet (+js)", default: 0] += 1; continue }
        if overBroad(r) {
            dropped["would block ordinary sites", default: 0] += 1
            FileHandle.standardError.write(Data("over-broad: \(String(decoding: try! JSONSerialization.data(withJSONObject: r, options: [.sortedKeys]), as: UTF8.self))\n".utf8))
            continue
        }
        if await compiles(encode([r]), id: "hm-probe") { kept.append(r) } else { dropped["rejected by WebKit", default: 0] += 1 }
        if i % 5000 == 0 { FileHandle.standardError.write(Data("\(i)/\(source.count)\n".utf8)) }
    }
    if kept.count > maxRules { dropped["over Safari's 150,000-rule limit", default: 0] += kept.count - maxRules; kept = Array(kept.prefix(maxRules)) }
    let out = encode(kept)
    guard await compiles(out, id: "hm-full") else { FileHandle.standardError.write(Data("cleaned list still fails to compile\n".utf8)); exit(1) }
    try! Data(out.utf8).write(to: URL(fileURLWithPath: args[2]))
    print("kept \(kept.count) of \(source.count) rules; dropped: \(dropped.sorted { $0.key < $1.key }.map { "\($0.value) \($0.key)" }.joined(separator: ", "))")
    exit(0)
}
RunLoop.main.run()
