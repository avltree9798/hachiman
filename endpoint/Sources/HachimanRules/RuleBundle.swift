import Foundation
import HachimanDomain

/// Verified rule bundle content (`hachiman.rulebundle.v1`). Signature and chain
/// checks happen in HachimanPolicy before this is called. Every rule is still
/// re-validated, so a compromised signer cannot make the evaluator misbehave.
public struct RuleBundle: Sendable {
    public let rules: [Rule]

    public static func decode(_ data: Data) throws -> RuleBundle {
        guard let root = try? StrictJSON.parse(data, maxBytes: 8 << 20), let o = root.objectValue, Set(o.keys) == ["format", "rules"],
            o["format"] == "hachiman.rulebundle.v1", let list = o["rules"]?.arrayValue, list.count <= 1000
        else { throw RuleDecodeError("invalid rule bundle") }
        let rules = try list.map { try Rule.decode($0, allowFixtureDigests: false) }
        guard Set(rules.map(\.id)).count == rules.count else { throw RuleDecodeError("duplicate rule id in bundle") }
        return RuleBundle(rules: rules)
    }
}
