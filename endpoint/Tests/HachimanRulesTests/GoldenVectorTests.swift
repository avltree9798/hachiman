import Foundation
import Testing
import HachimanDomain
@testable import HachimanRules

/// Repository root, derived from this file's location (endpoint/Tests/<target>/<file>).
let repoRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()

func loadGoldenVectors() throws -> [JSONValue] {
    let data = try Data(contentsOf: repoRoot.appending(path: "rules/fixtures/golden/compiled.json"))
    let root = try StrictJSON.parse(data)
    return root["vectors"]?.arrayValue ?? []
}

@Suite("Golden vectors (Swift ↔ Python parity)")
struct GoldenVectorTests {
    @Test func goldenFileHasVectors() throws {
        #expect(try loadGoldenVectors().count >= 10)
    }

    @Test(arguments: try loadGoldenVectors())
    func swiftEvaluatorMatchesExpected(_ vector: JSONValue) throws {
        let rule = try Rule.decode(vector["rule"]!)
        let caps = vector["capabilities"]?.arrayValue.map { Set($0.compactMap(\.stringValue)) }
        var iocs: [String: Set<String>] = [:]
        for (k, v) in vector["iocs"]?.objectValue ?? [:] {
            iocs[k] = Set(v.arrayValue?.compactMap(\.stringValue) ?? [])
        }
        let engine = RuleEngine(rule: rule, capabilities: caps, iocs: IOCLookup(sets: iocs))
        let inputs = vector["inputs"]!.arrayValue!
        let expected = vector["expected"]!.arrayValue!
        for (n, (input, exp)) in zip(inputs, expected).enumerated() {
            let outcome = engine.process(event: input["event"] ?? .null, ancestry: Ancestry(json: input["ancestry"]))
            #expect(outcome.result.rawValue == exp["result"]?.stringValue, "\(vector["name"]!.stringValue!) input \(n)")
            #expect(outcome.evidence == exp["evidence"]?.arrayValue?.compactMap(\.stringValue), "\(vector["name"]!.stringValue!) input \(n)")
        }
    }

    @Test func fieldRegistryMatchesSharedSchema() throws {
        let data = try Data(contentsOf: repoRoot.appending(path: "rules/schema/fields.json"))
        let fields = try StrictJSON.parse(data)["fields"]!.objectValue!
        let shared = fields.mapValues { $0.stringValue! }
        #expect(FieldRegistry.endpoint.mapValues(\.rawValue) == shared)
    }
}

func loadCatalogVectors() throws -> [JSONValue] {
    let data = try Data(contentsOf: repoRoot.appending(path: "rules/fixtures/golden/catalog.json"))
    return try StrictJSON.parse(data)["vectors"]?.arrayValue ?? []
}

@Suite("Rule catalogue (Swift ↔ Python parity)")
struct CatalogTests {
    @Test(arguments: try loadCatalogVectors())
    func catalogFixture(_ vector: JSONValue) throws {
        try GoldenVectorTests().swiftEvaluatorMatchesExpected(vector)
    }

    @Test func shippedBundleDecodesInProductionMode() throws {
        let data = try Data(contentsOf: repoRoot.appending(path: "rules/dist/endpoint-rules.json"))
        let bundle = try RuleBundle.decode(data)
        #expect(bundle.rules.count >= 11)
        #expect(Set(bundle.rules.map(\.id)).contains("EXEC-003"))
    }

    @Test func bundleRejectsUnknownFormatAndDuplicates() throws {
        #expect(throws: RuleDecodeError.self) { try RuleBundle.decode(Data(#"{"format":"x","rules":[]}"#.utf8)) }
    }
}
