import Foundation

/// Admin-managed blocked destinations (from the signed group policy).
public struct Blocklist: Sendable, Equatable, Codable {
    public let domains: [String]
    public let addresses: [String]

    public static let empty = Blocklist(domains: [], addresses: [])
    static let maxEntries = 1000

    public init(domains: [String], addresses: [String]) {
        self.domains = Array(Set(domains.compactMap(Self.normaliseDomain))).sorted().prefix(Self.maxEntries).map { $0 }
        self.addresses = Array(Set(addresses.filter(Self.isIP))).sorted().prefix(Self.maxEntries).map { $0 }
    }

    static func normaliseDomain(_ raw: String) -> String? {
        var d = raw.lowercased().trimmingCharacters(in: .whitespaces)
        while d.hasSuffix(".") { d.removeLast() }
        guard (1...253).contains(d.utf8.count), d.contains("."), !d.contains(".."), !d.hasPrefix(".") else { return nil }
        guard d.unicodeScalars.allSatisfy({ ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "-" || $0 == "." }) else { return nil }
        return d
    }

    static func isIP(_ s: String) -> Bool {
        var v4 = in_addr(), v6 = in6_addr()
        return inet_pton(AF_INET, s, &v4) == 1 || inet_pton(AF_INET6, s, &v6) == 1
    }

    public func blocks(host: String?, address: String?) -> Bool {
        if let a = address, addresses.contains(a) { return true }
        guard let h = host.flatMap(Self.normaliseDomain) else { return false }
        return domains.contains { h == $0 || h.hasSuffix("." + $0) }
    }
}

public enum NetworkVerdict: String, Sendable, Equatable {
    case allow, dropIsolated = "blocked_isolation", dropBlocked = "blocked_policy"

    /// Isolation takes precedence; otherwise the blocklist applies.
    public static func decide(_ f: FlowFacts, isolation: IsolationState, blocklist: Blocklist) -> NetworkVerdict {
        if isolation.isolated { return IsolationPolicy.allows(f, isolation) ? .allow : .dropIsolated }
        return blocklist.blocks(host: f.remoteHost, address: f.remoteAddress) ? .dropBlocked : .allow
    }
}

/// One observed connection (no payload, ever).
public struct FlowRecord: Codable, Sendable, Equatable {
    public let atMicros: Int64
    public let pid: Int32
    public let app: String?        // signing identifier of the app that opened it
    public let remoteHost: String?
    public let remoteAddress: String?
    public let remotePort: Int
    public let proto: String       // tcp | udp
    public let verdict: String

    public init(atMicros: Int64, pid: Int32, app: String?, remoteHost: String?, remoteAddress: String?, remotePort: Int, proto: String, verdict: String) {
        self.atMicros = atMicros
        self.pid = pid
        self.app = app.map { String($0.prefix(256)) }
        self.remoteHost = remoteHost.map { String($0.prefix(253)) }
        self.remoteAddress = remoteAddress
        self.remotePort = remotePort
        self.proto = proto
        self.verdict = verdict
    }
}

/// Bounded buffer of recent flows, drained by the daemon. Oldest entries are dropped (and counted).
public final class FlowRing: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [FlowRecord] = []
    private var dropped = 0
    let capacity: Int

    public init(capacity: Int = 4096) { self.capacity = capacity }

    public func append(_ r: FlowRecord) {
        lock.withLock {
            items.append(r)
            if items.count > capacity {
                items.removeFirst(items.count - capacity)
                dropped += 1
            }
        }
    }

    public func drain() -> (flows: [FlowRecord], dropped: Int) {
        lock.withLock {
            defer { items = []; dropped = 0 }
            return (items, dropped)
        }
    }
}
