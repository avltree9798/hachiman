import Foundation
import HachimanDomain

/// One explainable threat finding with a concrete remediation.
public struct Finding: Sendable, Equatable, Identifiable, Codable {
    public enum Category: String, Sendable, Codable { case device, network, web, messaging, os }
    public let id: String
    public let category: Category
    public let severity: Severity
    public let title: String
    public let detail: String
    public let remediation: String

    public init(id: String, category: Category, severity: Severity, title: String, detail: String, remediation: String) {
        self.id = id
        self.category = category
        self.severity = severity
        self.title = title
        self.detail = detail
        self.remediation = remediation
    }
}

/// Overall device risk. "No issues found" is the best level; nothing here ever claims a device is clean.
public struct RiskSummary: Sendable, Equatable {
    public enum Level: String, Sendable, Codable, Comparable {
        case noIssuesFound = "no_issues_found", low, medium, high, critical
        static let order: [Level] = [.noIssuesFound, .low, .medium, .high, .critical]
        public static func < (a: Level, b: Level) -> Bool { order.firstIndex(of: a)! < order.firstIndex(of: b)! }
    }
    public let level: Level
    public let findings: [Finding]

    public init(findings: [Finding]) {
        self.findings = findings.sorted { $0.severity != $1.severity ? $0.severity > $1.severity : $0.id < $1.id }
        switch self.findings.first?.severity {
        case .critical?: level = .critical
        case .high?: level = .high
        case .medium?: level = .medium
        case .low?, .informational?: level = .low
        case nil: level = .noIssuesFound
        }
    }

    public var headline: String {
        switch level {
        case .noIssuesFound: "No issues found by the checks this device supports"
        case .low: "Low risk"
        case .medium: "Some risks need attention"
        case .high: "High risk: act soon"
        case .critical: "Critical risk: act now"
        }
    }
}
