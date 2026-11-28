import Foundation

/// iOS background app refresh for the companion. iOS decides when the app actually
/// runs; we only ask for the shortest interval it allows (15 minutes).
public enum BackgroundRefresh {
    public static let taskIdentifier = "uk.co.avltree9798.hachiman.companion.refresh"
    public static let minimumInterval: TimeInterval = 15 * 60

    public static func earliestBegin(after now: Date) -> Date { now.addingTimeInterval(minimumInterval) }
}

/// Ensures each completed scan is reported once, whether it finished in the
/// foreground (view update) or in a background refresh.
public struct ReportGate: Sendable {
    var lastReported: Date?
    public init() {}

    public mutating func shouldReport(scanAt: Date?) -> Bool {
        guard let scanAt, scanAt != lastReported else { return false }
        lastReported = scanAt
        return true
    }
}
