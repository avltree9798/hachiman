import Foundation
import HachimanDomain

public struct OSVersion: Sendable, Comparable, CustomStringConvertible {
    public let major: Int, minor: Int, patch: Int
    public init?(_ s: String) {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard (2...3).contains(parts.count) else { return nil }
        var n: [Int] = []
        for p in parts {
            guard (1...4).contains(p.count), p.allSatisfy({ $0.isASCII && $0.isNumber }), let v = Int(p) else { return nil }
            n.append(v)
        }
        (major, minor, patch) = (n[0], n[1], n.count == 3 ? n[2] : 0)
    }
    public var description: String { "\(major).\(minor).\(patch)" }
    public static func < (a: OSVersion, b: OSVersion) -> Bool { (a.major, a.minor, a.patch) < (b.major, b.minor, b.patch) }
}

public struct Advisory: Sendable, Equatable {
    public let id: String
    public let fixedIn: String
    public let severity: Severity
    /// True only when the signed mapping states the vulnerability applies to the
    /// device's version; otherwise "outdated" is a risk signal, not proof.
    public let confirmedApplicable: Bool
    public init(id: String, fixedIn: String, severity: Severity, confirmedApplicable: Bool) {
        self.id = id
        self.fixedIn = fixedIn
        self.severity = severity
        self.confirmedApplicable = confirmedApplicable
    }
}

/// Signed advisory mapping (MOB-002). Distinguishes risk from compromise.
public struct AdvisoryMapping: Sendable {
    public enum Status: Sendable, Equatable { case current, outdated, confirmedApplicable([String]), unknown }
    public let minimumSupported: String
    public let advisories: [Advisory]
    public init(minimumSupported: String, advisories: [Advisory]) {
        self.minimumSupported = minimumSupported
        self.advisories = advisories
    }

    public func status(osVersion: String?) -> Status {
        guard let s = osVersion, let v = OSVersion(s), let minimum = OSVersion(minimumSupported) else { return .unknown }
        let applicable = advisories.filter { a in
            guard let fixed = OSVersion(a.fixedIn) else { return false }
            return a.confirmedApplicable && v < fixed
        }.map(\.id)
        if !applicable.isEmpty { return .confirmedApplicable(applicable.sorted()) }
        if v < minimum { return .outdated }
        let unpatched = advisories.contains { OSVersion($0.fixedIn).map { v < $0 } ?? false }
        return unpatched ? .outdated : .current
    }
}

/// Non-invasive heuristics only (REQ-EPT-039). Never an attestation or a "clean" verdict.
public struct JailbreakSignals: Sendable {
    public enum Signal: String, Sendable, CaseIterable {
        case suspiciousURLSchemeAvailable = "suspicious_url_scheme_available"
        case knownJailbreakArtefactPresent = "known_jailbreak_artefact_present"
        case sandboxWritableOutsideContainer = "sandbox_writable_outside_container"
        case unexpectedDynamicLibrary = "unexpected_dynamic_library"
    }
    public enum Assessment: Sendable, Equatable {
        case insufficientEvidence
        case multipleIndicators(Int)
        /// No outcome of these heuristics proves a device is clean or compromised.
        public var isAttestation: Bool { false }
    }

    var values: [Signal: Bool?] = [:]
    public init() {}

    /// `nil` records that the probe could not run (unknown), never "false".
    public mutating func record(_ s: Signal, _ v: Bool?) { values[s] = .some(v) }

    public var positiveCount: Int { values.values.filter { $0 == true }.count }
    public var unknownCount: Int { values.values.filter { $0 == nil }.count }

    /// MOB-003 needs at least two independent positive signals.
    public var assessment: Assessment { positiveCount >= 2 ? .multipleIndicators(positiveCount) : .insufficientEvidence }
}
