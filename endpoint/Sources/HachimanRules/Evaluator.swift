import Foundation
import HachimanDomain

/// Three-valued truth (REQ-DET-002). `.unknown` never becomes a match.
public enum Truth: Sendable, Equatable {
    case `true`, `false`, unknown
    init(_ b: Bool) { self = b ? .true : .false }
}

/// Process ancestry supplied by correlation, nearest parent first.
public struct Ancestry: Sendable {
    public let chain: [JSONValue]
    public let complete: Bool
    public init(chain: [JSONValue], complete: Bool) {
        self.chain = chain
        self.complete = complete
    }
    public init?(json: JSONValue?) {
        guard let json, let chain = json["chain"]?.arrayValue else { return nil }
        self.init(chain: chain, complete: json["complete"] == .bool(true))
    }
}

/// Loaded, verified IOC sets by ID. Entries are canonical (NFC, lowercase).
public struct IOCLookup: Sendable {
    let sets: [String: Set<[UInt32]>]
    public init(sets: [String: Set<String>]) {
        self.sets = sets.mapValues { Set($0.map { Text.scalars(Text.nfc($0)) }) }
    }
    public static let empty = IOCLookup(sets: [:])
    /// True if `digest` is a member of any loaded set (used for typed alert identities).
    public func containsDigest(_ digest: String) -> Bool { sets.values.contains { $0.contains(Text.scalars(digest)) } }

    func contains(set: String, _ value: [UInt32]) -> Bool? {
        guard let s = sets[set] else { return nil }
        return s.contains(value)
    }
}

public enum Evaluator {
    static let maxContainsSubject = 8192

    public static func evaluate(_ p: Predicate, event: JSONValue, ancestry: Ancestry?, iocs: IOCLookup) -> Truth {
        switch p {
        case let .all(children):
            var result = Truth.true
            for c in children {
                switch evaluate(c, event: event, ancestry: ancestry, iocs: iocs) {
                case .false: return .false
                case .unknown: result = .unknown
                case .true: break
                }
            }
            return result
        case let .any(children):
            var result = Truth.false
            for c in children {
                switch evaluate(c, event: event, ancestry: ancestry, iocs: iocs) {
                case .true: return .true
                case .unknown: result = .unknown
                case .false: break
                }
            }
            return result
        case let .not(inner):
            switch evaluate(inner, event: event, ancestry: ancestry, iocs: iocs) {
            case .true: return .false
            case .false: return .true
            case .unknown: return .unknown
            }
        case let .ancestor(maxDepth, match):
            guard let ancestry else { return .unknown }
            var sawUnknown = false
            for node in ancestry.chain.prefix(maxDepth) {
                switch evaluate(match, event: .object(["process": node]), ancestry: nil, iocs: iocs) {
                case .true: return .true
                case .unknown: sawUnknown = true
                case .false: break
                }
            }
            if sawUnknown || (!ancestry.complete && ancestry.chain.count < maxDepth) { return .unknown }
            return .false
        case let .leaf(l):
            return leaf(l, event: event, iocs: iocs)
        }
    }

    static func leaf(_ l: Leaf, event: JSONValue, iocs: IOCLookup) -> Truth {
        let value = event.resolve(l.field)
        let known = value.map { !$0.isNull } ?? false
        if l.op == .exists { return Truth(known == l.flag) }
        guard known, let value else { return .unknown }

        if l.op == .inIOC {
            guard let set = l.iocSet, iocs.sets[set] != nil else { return .unknown }
            guard case let .string(s) = value else { return .false }
            if l.field == "url.hostname" {
                var host = Text.asciiFold(Text.nfc(s))
                if host.hasSuffix(".") { host.removeLast() }
                if host.isEmpty { return .false }
                let labels = host.split(separator: ".", omittingEmptySubsequences: false)
                guard iocs.sets[set] != nil else { return .unknown }
                for i in 0..<labels.count {
                    let candidate = labels[i...].joined(separator: ".")
                    if iocs.contains(set: set, Text.scalars(candidate)) == true { return .true }
                }
                return .false
            }
            guard let hit = iocs.contains(set: set, Text.scalars(Text.asciiFold(s))) else { return .unknown }
            return Truth(hit)
        }

        guard let first = l.values.first else { return .unknown }
        switch (value, first) {
        case let (.string(raw), .string):
            let subjectNFC = Text.nfc(raw)
            if l.op == .contains, subjectNFC.unicodeScalars.count > maxContainsSubject { return .unknown }
            let subject = Text.scalars(l.caseInsensitive ? Text.asciiFold(subjectNFC) : subjectNFC)
            func norm(_ s: Scalar) -> [UInt32] {
                guard case let .string(o) = s else { return [] }
                let n = Text.nfc(o)
                return Text.scalars(l.caseInsensitive ? Text.asciiFold(n) : n)
            }
            switch l.op {
            case .eq: return Truth(subject == norm(first))
            case .in: return Truth(l.values.contains { subject == norm($0) })
            case .prefix: return Truth(subject.starts(with: norm(first)))
            case .suffix:
                let o = norm(first)
                return Truth(subject.count >= o.count && Array(subject.suffix(o.count)) == o)
            case .contains:
                let o = norm(first)
                guard !o.isEmpty, o.count <= subject.count else { return Truth(o.isEmpty) }
                for start in 0...(subject.count - o.count) where Array(subject[start..<(start + o.count)]) == o {
                    return .true
                }
                return .false
            default: return .false
            }
        case let (.int(v), .int(operand)):
            switch l.op {
            case .eq: return Truth(v == operand)
            case .in: return Truth(l.values.contains(.int(v)))
            case .gt: return Truth(v > operand)
            case .gte: return Truth(v >= operand)
            case .lt: return Truth(v < operand)
            case .lte: return Truth(v <= operand)
            default: return .false
            }
        case let (.bool(v), .bool(operand)):
            switch l.op {
            case .eq: return Truth(v == operand)
            case .in: return Truth(l.values.contains(.bool(v)))
            default: return .false
            }
        default:
            return .false  // runtime type mismatch: no coercion
        }
    }
}
