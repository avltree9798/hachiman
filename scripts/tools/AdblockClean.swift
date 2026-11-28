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
