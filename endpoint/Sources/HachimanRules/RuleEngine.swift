import Foundation
import HachimanDomain

public enum RuleResult: String, Sendable { case match, noMatch = "no_match", unknown }

public struct RuleOutcome: Sendable, Equatable {
    public let result: RuleResult
    public let evidence: [String]
    static let noMatch = RuleOutcome(result: .noMatch, evidence: [])
    static let unknown = RuleOutcome(result: .unknown, evidence: [])
}

public struct RuleEngineStats: Sendable, Equatable {
    public var late = 0
    public var groupsEvicted = 0
    public var entriesEvicted = 0
    public var unknown = 0
}

/// Stateful, bounded evaluator for one rule. Mirrors the Python reference
/// `RuleEngine` exactly; golden vectors enforce parity. Not thread-safe by
/// design: owned by an actor in the daemon (REQ-EPT-001).
public final class RuleEngine {
    public let rule: Rule
    let capabilities: Set<String>?
    var iocs: IOCLookup
    let maxGroups: Int
    let maxEntries: Int
    public private(set) var stats = RuleEngineStats()

    struct Entry {
        let time: Int64
        let idBytes: [UInt8]
        let id: String
        let distinct: JSONValue  // count: distinct key; unused for sequences
        let steps: Set<Int>  // sequence: matched step indices

        static func < (a: Entry, b: Entry) -> Bool {
            a.time != b.time ? a.time < b.time : a.idBytes.lexicographicallyPrecedes(b.idBytes)
        }
    }

    final class Group {
        var entries: [Entry] = []
        var ids = Set<String>()
        var maxTime: Int64
        var reported = Set<String>()
        var touched: UInt64
        init(maxTime: Int64, touched: UInt64) {
            self.maxTime = maxTime
            self.touched = touched
        }
    }

    var groups: [JSONValue: Group] = [:]
    var clock: UInt64 = 0

    public init(rule: Rule, capabilities: Set<String>? = nil, iocs: IOCLookup = .empty, maxGroups: Int = 4096, maxEntries: Int = 1024) {
        self.rule = rule
        self.capabilities = capabilities
        self.iocs = iocs
        self.maxGroups = maxGroups
        self.maxEntries = maxEntries
    }

    public func updateIOCs(_ lookup: IOCLookup) { iocs = lookup }

    public var missingCapabilities: Set<String> {
        guard let capabilities else { return [] }
        return rule.requiredCapabilities.subtracting(capabilities)
    }

    public func process(event: JSONValue, ancestry: Ancestry?) -> RuleOutcome {
        guard let eid = event["event_id"]?.stringValue, missingCapabilities.isEmpty else { return unknown() }
        let r = Evaluator.evaluate(rule.match, event: event, ancestry: ancestry, iocs: iocs)
        guard let corr = rule.correlation else {
            switch r {
            case .true: return RuleOutcome(result: .match, evidence: [eid])
            case .false: return .noMatch
            case .unknown: return unknown()
            }
        }
        switch r {
        case .unknown: return unknown()
        case .false: return .noMatch
        case .true: break
        }
        switch corr {
        case let .count(w, threshold, groupBy, distinct):
            return count(event: event, eid: eid, window: w * 1_000_000, threshold: threshold, groupBy: groupBy, distinct: distinct)
        case let .sequence(w, groupBy, steps):
            return sequence(event: event, ancestry: ancestry, eid: eid, window: w * 1_000_000, groupBy: groupBy, steps: steps)
        }
    }

    func unknown() -> RuleOutcome {
        stats.unknown += 1
        return .unknown
    }

    static func typedKey(_ v: JSONValue?) -> JSONValue? {
        switch v {
        case let .string(s)?: .array(["string", .string(Text.nfc(s))])
        case let .int(i)?: .array(["int", .int(i)])
        case let .bool(b)?: .array(["bool", .bool(b)])
        default: nil
        }
    }

    func groupKey(_ event: JSONValue, _ fields: [String]) -> JSONValue? {
        var parts: [JSONValue] = []
        for f in fields {
            guard let k = Self.typedKey(event.resolve(f)) else { return nil }
            parts.append(k)
        }
        return .array(parts)
    }

    enum Admission {
        case admitted(Group, Int64)
        case unknown
        case duplicate
    }

    func admit(_ event: JSONValue, eid: String, window: Int64, groupBy: [String]) -> Admission {
        guard let key = groupKey(event, groupBy), let ts = event["occurred_at"]?.stringValue,
            let t = UTCTimestamp.parseMicros(ts)
        else { return .unknown }
        clock += 1
        if let g = groups[key] {
            if t < g.maxTime - window {
                stats.late += 1
                return .unknown
            }
            if g.ids.contains(eid) { return .duplicate }
            g.touched = clock
            return .admitted(g, t)
        }
        if groups.count >= maxGroups, let oldest = groups.min(by: { $0.value.touched < $1.value.touched })?.key {
            groups.removeValue(forKey: oldest)
            stats.groupsEvicted += 1
        }
        let g = Group(maxTime: t, touched: clock)
        groups[key] = g
        return .admitted(g, t)
    }

    func insert(_ g: Group, _ e: Entry, window: Int64) {
        let idx = g.entries.firstIndex { e < $0 } ?? g.entries.count
        g.entries.insert(e, at: idx)
        g.ids.insert(e.id)
        g.maxTime = max(g.maxTime, e.time)
        let floor = g.maxTime - window
        while let first = g.entries.first, first.time < floor || g.entries.count > maxEntries {
            g.entries.removeFirst()
            g.ids.remove(first.id)
            g.reported.remove(first.id)
            if first.time >= floor { stats.entriesEvicted += 1 }
        }
    }

    func count(event: JSONValue, eid: String, window: Int64, threshold: Int, groupBy: [String], distinct: String?) -> RuleOutcome {
        let dkey: JSONValue
        if let distinct {
            guard let k = Self.typedKey(event.resolve(distinct)) else { return unknown() }
            dkey = k
        } else {
            dkey = .array(["event_id", .string(eid)])
        }
        let g: Group
        let t: Int64
        switch admit(event, eid: eid, window: window, groupBy: groupBy) {
        case .unknown: return unknown()
        case .duplicate: return .noMatch
        case let .admitted(group, time): (g, t) = (group, time)
        }
        let idBytes = Array(eid.utf8)
        insert(g, Entry(time: t, idBytes: idBytes, id: eid, distinct: dkey, steps: []), window: window)
        guard g.entries.contains(where: { $0.time == t && $0.idBytes == idBytes }) else { return .noMatch }
        for start in g.entries {
            let s = start.time
            guard s <= t, t <= s + window else { continue }
            var seen: [JSONValue: String] = [:]
            var order: [String] = []
            for e in g.entries where s <= e.time && e.time <= s + window && seen[e.distinct] == nil {
                seen[e.distinct] = e.id
                order.append(e.id)
            }
            if seen.count >= threshold { return RuleOutcome(result: .match, evidence: Array(order.prefix(50))) }
        }
        return .noMatch
    }

    func sequence(event: JSONValue, ancestry: Ancestry?, eid: String, window: Int64, groupBy: [String], steps: [Predicate]) -> RuleOutcome {
        var matched = Set<Int>()
        var sawUnknown = false
        for (i, step) in steps.enumerated() {
            switch Evaluator.evaluate(step, event: event, ancestry: ancestry, iocs: iocs) {
            case .true: matched.insert(i)
            case .unknown: sawUnknown = true
            case .false: break
            }
        }
        if matched.isEmpty { return sawUnknown ? unknown() : .noMatch }
        let g: Group
        let t: Int64
        switch admit(event, eid: eid, window: window, groupBy: groupBy) {
        case .unknown: return unknown()
        case .duplicate: return .noMatch
        case let .admitted(group, time): (g, t) = (group, time)
        }
        insert(g, Entry(time: t, idBytes: Array(eid.utf8), id: eid, distinct: .null, steps: matched), window: window)
        let last = steps.count - 1
        var evidence: [String] = []
        for (idx, cand) in g.entries.enumerated() where cand.steps.contains(last) && !g.reported.contains(cand.id) {
            var chain = [cand]
            var cur = idx
            var ok = true
            for stepNo in stride(from: last - 1, through: 0, by: -1) {
                var found: Int?
                var j = cur - 1
                while j >= 0 {
                    let e = g.entries[j]
                    if e.time < cand.time - window { break }
                    if e.steps.contains(stepNo) {
                        found = j
                        break
                    }
                    j -= 1
                }
                guard let f = found else {
                    ok = false
                    break
                }
                chain.append(g.entries[f])
                cur = f
            }
            if ok {
                g.reported.insert(cand.id)
                for e in chain.reversed() where !evidence.contains(e.id) { evidence.append(e.id) }
            }
        }
        return evidence.isEmpty ? .noMatch : RuleOutcome(result: .match, evidence: Array(evidence.prefix(50)))
    }
}
