import Foundation
import HachimanDomain
import HachimanResponse

/// Drains connection records from the network filter. Every connection is kept
/// in a bounded in-memory window for the console's "Recent connections"; only
/// blocked attempts become stored events (they feed NET-001), so routine traffic
/// never fills the local event store.
public actor NetworkMonitor {
    let pipeline: DetectionPipeline
    let fetch: @Sendable () async -> [FlowRecord]?
    let capacity: Int
    var window: [FlowRecord] = []
    /// Whether the last poll reached the filter (the console's action needs a running filter).
    public private(set) var reachable = false

    public init(pipeline: DetectionPipeline, capacity: Int = 2000, fetch: @escaping @Sendable () async -> [FlowRecord]?) {
        self.pipeline = pipeline
        self.capacity = capacity
        self.fetch = fetch
    }

    static func event(_ f: FlowRecord) -> JSONValue {
        var n: [String: JSONValue] = ["verdict": .string(f.verdict), "remote_port": .int(Int64(f.remotePort)), "protocol": .string(f.proto)]
        if let h = f.remoteHost { n["remote_host"] = .string(h) }
        if let a = f.remoteAddress { n["remote_address"] = .string(a) }
        if let app = f.app { n["app"] = .string(app) }
        return ["kind": "network.blocked", "occurred_at": .string(UTCTimestamp.format(micros: f.atMicros)), "network": .object(n)]
    }

    /// Returns how many blocked attempts were ingested.
    @discardableResult
    public func poll(nowMicros: Int64) async -> Int {
        guard let flows = await fetch() else {
            reachable = false
            return 0
        }
        reachable = true
        guard !flows.isEmpty else { return 0 }
        window.append(contentsOf: flows)
        if window.count > capacity { window.removeFirst(window.count - capacity) }
        let blocked = flows.filter { $0.verdict == NetworkVerdict.dropBlocked.rawValue }
        if !blocked.isEmpty { try? await pipeline.ingestLocal(blocked.map(Self.event), source: "netfilter", nowMicros: nowMicros) }
        return blocked.count
    }

    public func recent() -> [FlowRecord] { window.reversed() }

    /// The report, or nil if the filter isn't running (never drains the filter itself).
    public func reportIfReachable() -> JSONValue? {
        // Not `reachable ? report() : nil`: that ternary types `nil` as JSONValue.null (a value), not a missing one.
        guard reachable else { return nil }
        return report()
    }

    /// Output for the collect_network action: newest first, strings sent once.
    public func report() -> JSONValue {
        var table = StringTable()
        var rows: [JSONValue] = []
        for f in recent() {
            rows.append(.array([.int(f.atMicros), .int(Int64(f.pid)), table.intern(f.app), table.intern(f.remoteHost), table.intern(f.remoteAddress),
                                .int(Int64(f.remotePort)), table.intern(f.proto), table.intern(f.verdict)]))
        }
        return ["columns": ["at", "pid", "app", "remote_host", "remote_address", "remote_port", "protocol", "verdict"],
                "strings": table.json, "connections": .array(rows)]
    }
}


/// Strings sent once per report; rows refer to them by index (-1 = none).
struct StringTable {
    private(set) var strings: [String] = []
    private var index: [String: Int] = [:]

    mutating func intern(_ s: String?) -> JSONValue {
        guard let s else { return .int(-1) }
        if let i = index[s] { return .int(Int64(i)) }
        index[s] = strings.count
        strings.append(s)
        return .int(Int64(strings.count - 1))
    }

    var json: JSONValue { .array(strings.map { .string($0) }) }
}
