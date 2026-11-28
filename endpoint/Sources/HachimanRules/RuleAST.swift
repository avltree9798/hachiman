import Foundation
import HachimanDomain

public struct RuleDecodeError: Error, Sendable, CustomStringConvertible {
    public let message: String
    public var description: String { "rule decode error: \(message)" }
    init(_ m: String) { message = m }
}

public enum Scalar: Sendable, Hashable {
    case string(String)  // NFC-normalised at decode time
    case int(Int64)
    case bool(Bool)
}

public enum LeafOp: String, Sendable { case eq, `in`, prefix, suffix, contains, gt, gte, lt, lte, exists, inIOC = "in_ioc" }

public struct Leaf: Sendable {
    public let field: String
    public let op: LeafOp
    public let values: [Scalar]  // one element except for `in`
    public let flag: Bool  // `exists` operand
    public let iocSet: String?
    public let caseInsensitive: Bool
}

public indirect enum Predicate: Sendable {
    case all([Predicate])
    case any([Predicate])
    case not(Predicate)
    case ancestor(maxDepth: Int, match: Predicate)
    case leaf(Leaf)
}

public enum Correlation: Sendable {
    case count(windowSeconds: Int64, threshold: Int, groupBy: [String], distinct: String?)
    case sequence(windowSeconds: Int64, groupBy: [String], steps: [Predicate])
}

/// Compiled endpoint rule (canonical JSON AST v1). Fleet rules are cloud-only
/// and are rejected here (REQ-DET-001: agents execute endpoint rules only).
public struct Rule: Sendable {
    public let id: String
    public let version: Int
    public let platforms: Set<Platform>
    public let title: String
    public let description: String
    public let severity: Severity
    public let confidence: Confidence
    public let requiredCapabilities: Set<String>
    public let dedupWindowSeconds: Int
    public let match: Predicate
    public let correlation: Correlation?
    public let attack: [String]
    public let recommendedNextSteps: [String]
    public let enabledByDefault: Bool

    static let requiredKeys: Set<String> = [
        "schema_version", "id", "version", "platforms", "scope", "title", "description", "severity",
        "severity_rationale", "confidence", "false_positives", "required_capabilities", "dedup_window_seconds", "action",
        "match",
    ]
    static let optionalKeys: Set<String> = ["correlation", "attack", "recommended_next_steps", "enabled_by_default"]

    public static func decode(_ json: JSONValue, allowFixtureDigests: Bool = false) throws -> Rule {
        guard let o = json.objectValue else { throw RuleDecodeError("rule must be an object") }
        let keys = Set(o.keys)
        guard requiredKeys.isSubset(of: keys) else { throw RuleDecodeError("missing keys \(requiredKeys.subtracting(keys).sorted())") }
        guard keys.subtracting(requiredKeys).subtracting(optionalKeys).isEmpty else { throw RuleDecodeError("unknown keys") }
        guard o["schema_version"] == .int(1) else { throw RuleDecodeError("unsupported schema_version") }
        guard o["scope"] == .string("endpoint") else { throw RuleDecodeError("only endpoint rules execute on devices") }
        guard o["action"] == .string("alert") else { throw RuleDecodeError("P0 supports alert-only rules") }
        guard let id = o["id"]?.stringValue, Self.validID(id) else { throw RuleDecodeError("invalid id") }
        guard let version = o["version"]?.intValue, (1...Int64(Int32.max)).contains(version) else { throw RuleDecodeError("invalid version") }
        guard let plats = o["platforms"]?.arrayValue, !plats.isEmpty else { throw RuleDecodeError("invalid platforms") }
        var platforms = Set<Platform>()
        for p in plats {
            guard let s = p.stringValue, let v = Platform(rawValue: s) else { throw RuleDecodeError("invalid platform") }
            platforms.insert(v)
        }
        guard let sev = o["severity"]?.stringValue.flatMap(Severity.init(rawValue:)) else { throw RuleDecodeError("invalid severity") }
        guard let conf = o["confidence"]?.stringValue.flatMap(Confidence.init(rawValue:)) else { throw RuleDecodeError("invalid confidence") }
        guard let window = o["dedup_window_seconds"]?.intValue, (60...86_400).contains(window) else {
            throw RuleDecodeError("invalid dedup window")
        }
        guard let capsJSON = o["required_capabilities"]?.arrayValue else { throw RuleDecodeError("invalid capabilities") }
        var caps = Set<String>()
        for c in capsJSON {
            guard let s = c.stringValue, FieldRegistry.capabilities.contains(s) else { throw RuleDecodeError("unknown capability") }
            caps.insert(s)
        }
        guard let title = o["title"]?.stringValue, !title.isEmpty, title.count <= 200,
            let description = o["description"]?.stringValue, description.count <= 4000
        else { throw RuleDecodeError("invalid title/description") }

        var ctx = DecodeContext(allowFixtureDigests: allowFixtureDigests)
        let match = try ctx.predicate(o["match"]!, depth: 0)
        var correlation: Correlation?
        if let c = o["correlation"] { correlation = try ctx.correlation(c) }
        let attack = try stringList(o["attack"], "attack")
        let steps = try stringList(o["recommended_next_steps"], "recommended_next_steps")
        var enabled = true
        if let e = o["enabled_by_default"] {
            guard let b = e.boolValue else { throw RuleDecodeError("enabled_by_default must be bool") }
            enabled = b
        }
        return Rule(
            id: id, version: Int(version), platforms: platforms, title: title, description: description, severity: sev,
            confidence: conf, requiredCapabilities: caps, dedupWindowSeconds: Int(window), match: match,
            correlation: correlation, attack: attack, recommendedNextSteps: steps, enabledByDefault: enabled)
    }

    static func stringList(_ v: JSONValue?, _ name: String) throws -> [String] {
        guard let v else { return [] }
        guard let a = v.arrayValue, a.count <= 32 else { throw RuleDecodeError("\(name) must be a list") }
        return try a.map {
            guard let s = $0.stringValue, s.count <= 1000 else { throw RuleDecodeError("\(name) entries must be strings") }
            return s
        }
    }

    static func validID(_ id: String) -> Bool {
        // [A-Z][A-Z0-9]{1,15}-[0-9]{3}
        let parts = id.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 2, let head = parts.first, let tail = parts.last else { return false }
        let h = Array(head.utf8), t = Array(tail.utf8)
        guard (2...16).contains(h.count), t.count == 3, (0x41...0x5A).contains(h[0]) else { return false }
        return h.allSatisfy { (0x41...0x5A).contains($0) || (0x30...0x39).contains($0) } && t.allSatisfy { (0x30...0x39).contains($0) }
    }
}

struct DecodeContext {
    let allowFixtureDigests: Bool
    var nodes = 0
    static let maxNodes = 512
    static let maxDepth = 16

    mutating func predicate(_ j: JSONValue, depth: Int, ancestorScope: Bool = false) throws -> Predicate {
        guard depth <= Self.maxDepth else { throw RuleDecodeError("predicate depth limit exceeded") }
        nodes += 1
        guard nodes <= Self.maxNodes else { throw RuleDecodeError("predicate count limit exceeded") }
        guard let o = j.objectValue else { throw RuleDecodeError("predicate must be an object") }
        for key in ["all", "any"] where o[key] != nil {
            guard o.count == 1, let items = o[key]?.arrayValue, !items.isEmpty else { throw RuleDecodeError("\(key) needs a non-empty list") }
            let children = try items.map { try predicate($0, depth: depth + 1, ancestorScope: ancestorScope) }
            return key == "all" ? .all(children) : .any(children)
        }
        if let inner = o["not"] {
            guard o.count == 1 else { throw RuleDecodeError("not must be the only key") }
            return .not(try predicate(inner, depth: depth + 1, ancestorScope: ancestorScope))
        }
        if let body = o["ancestor"] {
            guard o.count == 1, !ancestorScope, let b = body.objectValue, Set(b.keys) == ["max_depth", "match"],
                let md = b["max_depth"]?.intValue, (1...32).contains(md)
            else { throw RuleDecodeError("invalid ancestor") }
            return .ancestor(maxDepth: Int(md), match: try predicate(b["match"]!, depth: depth + 1, ancestorScope: true))
        }
        return .leaf(try leaf(o, ancestorScope: ancestorScope))
    }

    func leaf(_ o: [String: JSONValue], ancestorScope: Bool) throws -> Leaf {
        let keys = Set(o.keys)
        guard ["field", "op", "value"].allSatisfy(keys.contains), keys.subtracting(["field", "op", "value", "case_insensitive"]).isEmpty
        else { throw RuleDecodeError("leaf requires field, op, value") }
        guard let field = o["field"]?.stringValue, let ftype = FieldRegistry.endpoint[field] else { throw RuleDecodeError("unknown field") }
        if ancestorScope, !field.hasPrefix("process.") { throw RuleDecodeError("ancestor match may use process.* fields only") }
        guard let opName = o["op"]?.stringValue, let op = LeafOp(rawValue: opName) else { throw RuleDecodeError("unknown op") }
        var ci = false
        if let c = o["case_insensitive"] {
            guard let b = c.boolValue else { throw RuleDecodeError("case_insensitive must be bool") }
            ci = b
        }
        let value = o["value"]!
        switch op {
        case .exists:
            guard let b = value.boolValue, !ci else { throw RuleDecodeError("exists takes a bool") }
            return Leaf(field: field, op: op, values: [], flag: b, iocSet: nil, caseInsensitive: false)
        case .inIOC:
            guard FieldRegistry.iocFields.contains(field), !ci, let s = value.stringValue, Self.validIOCSet(s) else {
                throw RuleDecodeError("invalid in_ioc")
            }
            return Leaf(field: field, op: op, values: [], flag: false, iocSet: s, caseInsensitive: false)
        default: break
        }
        let allowed: Set<LeafOp>
        if FieldRegistry.digestLengths[field] != nil {
            allowed = [.eq, .in]
        } else {
            switch ftype {
            case .string: allowed = [.eq, .in, .prefix, .suffix, .contains]
            case .int: allowed = [.eq, .in, .gt, .gte, .lt, .lte]
            case .bool: allowed = [.eq, .in]
            }
        }
        guard allowed.contains(op) else { throw RuleDecodeError("op not valid for field type") }
        if ci, ftype != .string { throw RuleDecodeError("case_insensitive only for strings") }
        let raw: [JSONValue]
        if op == .in {
            guard let list = value.arrayValue, (1...10_000).contains(list.count) else { throw RuleDecodeError("in requires 1..10000 values") }
            raw = list
        } else {
            raw = [value]
        }
        let values = try raw.map { try scalar($0, ftype, field) }
        if op == .contains, case let .string(s) = values[0], !(1...256).contains(s.unicodeScalars.count) {
            throw RuleDecodeError("contains operand must be 1..256 code points")
        }
        if op == .prefix || op == .suffix, case let .string(s) = values[0], s.isEmpty { throw RuleDecodeError("empty operand") }
        return Leaf(field: field, op: op, values: values, flag: false, iocSet: nil, caseInsensitive: ci)
    }

    func scalar(_ v: JSONValue, _ t: FieldType, _ field: String) throws -> Scalar {
        switch (t, v) {
        case let (.int, .int(i)): return .int(i)
        case let (.bool, .bool(b)): return .bool(b)
        case let (.string, .string(s)):
            guard s.unicodeScalars.count <= 4096 else { throw RuleDecodeError("string operand too long") }
            let n = Text.nfc(s)
            if let len = FieldRegistry.digestLengths[field] { try checkDigest(n, len) }
            return .string(n)
        default: throw RuleDecodeError("operand type does not match field \(field)")
        }
    }

    func checkDigest(_ s: String, _ len: Int) throws {
        let u = Array(s.utf8)
        guard u.count == len, u.allSatisfy(Hex.isLowerHex) else { throw RuleDecodeError("invalid digest") }
        guard u.contains(where: { $0 != 0x30 }) else { throw RuleDecodeError("all-zero digest") }
        if Set(u).count == 1, !allowFixtureDigests { throw RuleDecodeError("repeated-character fixture digest") }
    }

    static func validIOCSet(_ s: String) -> Bool {
        let u = Array(s.utf8)
        guard (1...64).contains(u.count) else { return false }
        func ok(_ c: UInt8) -> Bool { (0x61...0x7A).contains(c) || (0x30...0x39).contains(c) }
        return ok(u[0]) && u.allSatisfy { ok($0) || $0 == 0x2E || $0 == 0x5F || $0 == 0x2D }
    }

    func groupFields(_ v: JSONValue?) throws -> [String] {
        guard let list = v?.arrayValue, list.count <= 8 else { throw RuleDecodeError("invalid group_by") }
        let fields = try list.map {
            guard let f = $0.stringValue, FieldRegistry.endpoint[f] != nil else { throw RuleDecodeError("unknown group_by field") }
            return f
        }
        guard Set(fields).count == fields.count else { throw RuleDecodeError("duplicate group_by field") }
        return fields
    }

    mutating func correlation(_ j: JSONValue) throws -> Correlation {
        guard let o = j.objectValue, let type = o["type"]?.stringValue,
            let w = o["window_seconds"]?.intValue, (1...86_400).contains(w)
        else { throw RuleDecodeError("invalid correlation") }
        switch type {
        case "count":
            guard Set(o.keys).subtracting(["type", "window_seconds", "threshold", "group_by", "distinct"]).isEmpty,
                let t = o["threshold"]?.intValue, (2...1024).contains(t)
            else { throw RuleDecodeError("invalid count correlation") }
            var distinct: String?
            if let d = o["distinct"] {
                guard let s = d.stringValue, FieldRegistry.endpoint[s] != nil else { throw RuleDecodeError("unknown distinct field") }
                distinct = s
            }
            return .count(windowSeconds: w, threshold: Int(t), groupBy: try groupFields(o["group_by"]), distinct: distinct)
        case "sequence":
            guard Set(o.keys) == ["type", "window_seconds", "group_by", "steps"], let steps = o["steps"]?.arrayValue,
                (2...8).contains(steps.count)
            else { throw RuleDecodeError("invalid sequence correlation") }
            let preds = try steps.map { try predicate($0, depth: 1) }
            return .sequence(windowSeconds: w, groupBy: try groupFields(o["group_by"]), steps: preds)
        default:
            throw RuleDecodeError("unknown correlation type")
        }
    }
}
