import Foundation
import HachimanDomain

/// Signed, typed IOC pack content (REQ-DET-005/010). Signature and chain
/// verification happen in HachimanPolicy before this content is loaded.
public struct IOCPack: Sendable {
    public enum Error: Swift.Error, Sendable, Equatable { case malformed(String) }

    public struct IOCSet: Sendable, Equatable {
        public let type: String
        public let entries: Set<String>
        public let provenance: String
        public let licence: String
        public let confidence: Confidence
        public let expiresAtMicros: Int64
    }

    public static let maxTotalEntries = 100_000
    public let sets: [String: IOCSet]
    public let stale: [String]

    public static func load(_ data: Data, nowMicros: Int64) throws -> IOCPack {
        guard let root = try? StrictJSON.parse(data, maxBytes: 16 << 20), let o = root.objectValue, Set(o.keys) == ["format", "sets"],
            o["format"] == "hachiman.iocpack.v1", let setsJSON = o["sets"]?.objectValue, setsJSON.count <= 64
        else { throw Error.malformed("pack header") }
        var total = 0
        var sets: [String: IOCSet] = [:]
        var stale: [String] = []
        for (id, v) in setsJSON {
            guard validSetID(id), let s = v.objectValue,
                Set(s.keys) == ["type", "entries", "revoked", "provenance", "licence", "confidence", "expires_at"],
                let type = s["type"]?.stringValue, ["sha256", "cdhash", "domain"].contains(type),
                let entries = s["entries"]?.arrayValue, let revoked = s["revoked"]?.arrayValue,
                let prov = s["provenance"]?.stringValue, !prov.isEmpty, prov.count <= 256,
                let lic = s["licence"]?.stringValue, !lic.isEmpty, lic.count <= 64,
                let conf = s["confidence"]?.stringValue.flatMap(Confidence.init(rawValue:)),
                let exp = s["expires_at"]?.stringValue.flatMap(UTCTimestamp.parseMicros)
            else { throw Error.malformed("set \(id)") }
            total += entries.count
            guard total <= maxTotalEntries else { throw Error.malformed("too many entries") }
            func parse(_ list: [JSONValue]) throws -> Set<String> {
                Set(try list.map { e in
                    guard let s = e.stringValue, valid(s, type: type) else { throw Error.malformed("invalid \(type) entry in \(id)") }
                    return s
                })
            }
            let live = try parse(entries).subtracting(try parse(revoked))
            sets[id] = IOCSet(type: type, entries: live, provenance: prov, licence: lic, confidence: conf, expiresAtMicros: exp)
            if exp < nowMicros { stale.append(id) }
        }
        return IOCPack(sets: sets, stale: stale.sorted())
    }

    static func validSetID(_ s: String) -> Bool {
        let u = Array(s.utf8)
        guard (1...64).contains(u.count) else { return false }
        return u.allSatisfy { (0x61...0x7A).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2D || $0 == 0x2E || $0 == 0x5F }
    }

    static func valid(_ s: String, type: String) -> Bool {
        switch type {
        case "sha256", "cdhash":
            let len = type == "sha256" ? 64 : 40
            let u = Array(s.utf8)
            // Repeated-character digests are test fixtures and never ship (REQ-DET-005).
            return u.count == len && u.allSatisfy(Hex.isLowerHex) && Set(u).count > 1
        default:
            return URLCanonicaliser.isCanonicalHostname(s)
        }
    }

    public var lookupSets: [String: Set<String>] { sets.mapValues(\.entries) }
}

public enum URLCanonicaliser {
    public enum Result: Sendable, Equatable { case host(String), unsupported(String) }

    /// Strict LDH hostname: lowercase ASCII, labels 1–63, total ≤ 253, at least one dot.
    /// Internationalised names are compared in IDNA ASCII (xn--) form. IP literals are not domains.
    public static func isCanonicalHostname(_ h: String) -> Bool {
        let u = Array(h.utf8)
        guard (1...253).contains(u.count), u.contains(0x2E) else { return false }
        let labels = h.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        for l in labels {
            let b = Array(l.utf8)
            guard (1...63).contains(b.count), b.first != 0x2D, b.last != 0x2D,
                b.allSatisfy({ (0x61...0x7A).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2D })
            else { return false }
        }
        return !labels.allSatisfy { $0.allSatisfy(\.isNumber) }  // reject dotted IPv4
    }

    /// Extracts only the hostname from explicit user input. Path, query,
    /// fragment and credentials are discarded and never stored (MOB-001).
    public static func hostname(_ raw: String) -> Result {
        let input = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !input.isEmpty, input.utf8.count <= 4096 else { return .unsupported("empty_or_too_long") }
        let withScheme = input.contains("://") ? input : "https://" + input
        guard let c = URLComponents(string: withScheme), let scheme = c.scheme?.lowercased(), ["http", "https"].contains(scheme) else {
            return .unsupported("scheme")
        }
        // `encodedHost` is the OS IDNA (UTS #46) ASCII form; `host` would be Unicode-decoded.
        guard var host = c.encodedHost, !host.isEmpty else { return .unsupported("no_host") }
        if host.hasPrefix("[") { return .unsupported("ip_literal") }
        if host.contains("%") || host.unicodeScalars.contains(where: { !$0.isASCII }) { return .unsupported("non_ascii_host") }
        host = host.lowercased()
        if host.hasSuffix(".") { host.removeLast() }
        guard isCanonicalHostname(host) else { return .unsupported("invalid_hostname") }
        return .host(host)
    }
}

public struct URLCheckResult: Sendable, Equatable, CustomStringConvertible {
    public enum Verdict: String, Sendable { case match, noMatch = "no_match", unknown, unsupported }
    public let verdict: Verdict
    public let hostname: String?
    public let matchedIndicator: String?
    public init(verdict: Verdict, hostname: String?, matchedIndicator: String?) {
        self.verdict = verdict
        self.hostname = hostname
        self.matchedIndicator = matchedIndicator
    }
    public var description: String { "URLCheckResult(\(verdict.rawValue), host: \(hostname ?? "-"))" }
}

/// User-initiated reputation check against signed domain IOCs. It is not
/// browsing history and not continuous network protection (REQ-EPT-037).
public struct URLChecker: Sendable {
    let set: IOCPack.IOCSet?
    public init(pack: IOCPack, setID: String) { set = pack.sets[setID] }

    public func check(_ input: String) -> URLCheckResult {
        guard case let .host(host) = URLCanonicaliser.hostname(input) else {
            return URLCheckResult(verdict: .unsupported, hostname: nil, matchedIndicator: nil)
        }
        guard let set, set.type == "domain" else { return URLCheckResult(verdict: .unknown, hostname: host, matchedIndicator: nil) }
        let labels = host.split(separator: ".")
        for i in 0..<labels.count {
            let candidate = labels[i...].joined(separator: ".")
            if set.entries.contains(candidate) { return URLCheckResult(verdict: .match, hostname: host, matchedIndicator: candidate) }
        }
        return URLCheckResult(verdict: .noMatch, hostname: host, matchedIndicator: nil)
    }
}
