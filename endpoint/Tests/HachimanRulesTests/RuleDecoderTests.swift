import Testing
import HachimanDomain
@testable import HachimanRules

/// Defence in depth: even a validly signed bundle is re-validated before use
/// (a compromised signer must not be able to make the evaluator misbehave).
@Suite("Rule AST decoder")
struct RuleDecoderTests {
    static func rule(match: JSONValue, extra: [String: JSONValue] = [:]) -> JSONValue {
        var o: [String: JSONValue] = [
            "schema_version": 1, "id": "TEST-001", "version": 1, "platforms": ["macos"], "scope": "endpoint",
            "title": "t", "description": "d", "severity": "high", "severity_rationale": "r", "confidence": "high",
            "false_positives": ["x"], "required_capabilities": ["process.exec"], "dedup_window_seconds": 3600,
            "action": "alert", "match": match,
        ]
        for (k, v) in extra { o[k] = v }
        return .object(o)
    }

    static let okLeaf: JSONValue = ["field": "kind", "op": "eq", "value": "process.exec"]

    @Test func decodesValidRule() throws {
        let r = try Rule.decode(Self.rule(match: Self.okLeaf))
        #expect(r.id == "TEST-001" && r.severity == .high && r.dedupWindowSeconds == 3600)
    }

    @Test(arguments: [
        ["field": "nope", "op": "eq", "value": "x"],
        ["field": "kind", "op": "regex", "value": "x"],
        ["field": "process.pid", "op": "eq", "value": "1"],
        ["field": "process.pid", "op": "prefix", "value": 1],
        ["field": "kind", "op": "in", "value": []],
        ["field": "kind", "op": "in", "value": ["a", 1]],
        ["field": "kind", "op": "eq", "value": "x", "extra": true],
        ["all": []],
        ["not": ["field": "kind", "op": "eq", "value": "x"], "all": [["field": "kind", "op": "eq", "value": "x"]]],
        ["ancestor": ["max_depth": 33, "match": ["field": "process.pid", "op": "eq", "value": 1]]],
        ["ancestor": ["max_depth": 2, "match": ["field": "kind", "op": "eq", "value": "x"]]],
        ["field": "process.signing_id", "op": "in_ioc", "value": "x"],
        ["field": "process.sha256", "op": "eq", "value": "ABC"],
        ["field": "process.pid", "op": "eq", "value": 1, "case_insensitive": true],
        ["field": "kind", "op": "contains", "value": ""],
    ] as [JSONValue])
    func rejectsInvalidPredicates(_ match: JSONValue) {
        #expect(throws: RuleDecodeError.self) { try Rule.decode(Self.rule(match: match)) }
    }

    @Test(arguments: [
        ["schema_version": 2], ["action": "kill"], ["severity": "severe"], ["dedup_window_seconds": 5],
        ["scope": "fleet"], ["platforms": ["windows"]], ["unknown_key": 1], ["id": "bad id"],
    ] as [[String: JSONValue]])
    func rejectsInvalidRuleHeaders(_ extra: [String: JSONValue]) {
        #expect(throws: RuleDecodeError.self) { try Rule.decode(Self.rule(match: Self.okLeaf, extra: extra)) }
    }

    @Test func rejectsPredicateBombs() {
        var deep: JSONValue = Self.okLeaf
        for _ in 0..<17 { deep = ["not": deep] }
        #expect(throws: RuleDecodeError.self) { try Rule.decode(Self.rule(match: deep)) }
        let wide: JSONValue = .object(["any": .array(Array(repeating: Self.okLeaf, count: 513))])
        #expect(throws: RuleDecodeError.self) { try Rule.decode(Self.rule(match: wide)) }
    }

    @Test func rejectsFixtureDigestsInProductionMode() throws {
        let m: JSONValue = ["field": "process.sha256", "op": "in", "value": [.string(String(repeating: "a", count: 64))]]
        #expect(throws: RuleDecodeError.self) { try Rule.decode(Self.rule(match: m), allowFixtureDigests: false) }
        #expect((try? Rule.decode(Self.rule(match: m), allowFixtureDigests: true)) != nil)
    }
}
