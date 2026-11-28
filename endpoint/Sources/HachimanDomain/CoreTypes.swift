import Foundation

public enum Platform: String, Sendable, Codable, CaseIterable { case macos, ios }

public enum Severity: String, Sendable, Codable, CaseIterable, Comparable {
    case informational, low, medium, high, critical
    private var rank: Int { Self.allCases.firstIndex(of: self)! }
    public static func < (a: Severity, b: Severity) -> Bool { a.rank < b.rank }
}

public enum Confidence: String, Sendable, Codable, CaseIterable { case low, medium, high }

/// Local alert lifecycle (REQ-DET-012): open → acknowledged → resolved | false_positive; reopen with reason.
public enum AlertStatus: String, Sendable, Codable, CaseIterable {
    case open, acknowledged, resolved, falsePositive = "false_positive"

    public func canTransition(to next: AlertStatus) -> Bool {
        switch (self, next) {
        case (.open, .acknowledged), (.open, .resolved), (.open, .falsePositive),
            (.acknowledged, .resolved), (.acknowledged, .falsePositive),
            (.resolved, .open), (.falsePositive, .open), (.acknowledged, .open):
            true
        default: false
        }
    }

    /// Reopening always requires a reason; other transitions may carry one.
    public func requiresReason(to next: AlertStatus) -> Bool { next == .open }
}

/// 20-byte CodeDirectory hash (40 lowercase hex). Never a file SHA-256 (REQ-EPT-011).
public struct CDHash: Sendable, Hashable, Codable, CustomStringConvertible {
    public let hex: String
    public init?(bytes: [UInt8]) {
        guard bytes.count == 20, bytes.contains(where: { $0 != 0 }) else { return nil }
        hex = bytes.map { String(format: "%02x", $0) }.joined()
    }
    public init?(hex: String) {
        guard hex.utf8.count == 40, hex.utf8.allSatisfy(Hex.isLowerHex), hex.utf8.contains(where: { $0 != 0x30 }) else { return nil }
        self.hex = hex
    }
    public var description: String { hex }
    public init(from decoder: any Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let v = CDHash(hex: s) else { throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "invalid cdhash")) }
        self = v
    }
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(hex)
    }
}

/// Verified file SHA-256 (64 lowercase hex).
public struct SHA256Digest: Sendable, Hashable, Codable, CustomStringConvertible {
    public let hex: String
    public init?(bytes: [UInt8]) {
        guard bytes.count == 32 else { return nil }
        hex = bytes.map { String(format: "%02x", $0) }.joined()
    }
    public init?(hex: String) {
        guard hex.utf8.count == 64, hex.utf8.allSatisfy(Hex.isLowerHex) else { return nil }
        self.hex = hex
    }
    public var description: String { hex }
    public init(from decoder: any Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let v = SHA256Digest(hex: s) else { throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "invalid sha256")) }
        self = v
    }
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(hex)
    }
}

public enum Hex {
    public static func isLowerHex(_ c: UInt8) -> Bool { (0x30...0x39).contains(c) || (0x61...0x66).contains(c) }

    public static func encode<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    public static func decode(_ s: String) -> [UInt8]? {
        let u = Array(s.utf8)
        guard u.count % 2 == 0 else { return nil }
        var out = [UInt8]()
        out.reserveCapacity(u.count / 2)
        var i = 0
        while i < u.count {
            guard let hi = nibble(u[i]), let lo = nibble(u[i + 1]) else { return nil }
            out.append(hi << 4 | lo)
            i += 2
        }
        return out
    }

    private static func nibble(_ c: UInt8) -> UInt8? {
        switch c {
        case 0x30...0x39: c - 0x30
        case 0x61...0x66: c - 0x61 + 10
        case 0x41...0x46: c - 0x41 + 10
        default: nil
        }
    }
}
