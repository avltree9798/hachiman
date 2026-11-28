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

/// On-demand scans requested by the console through an APNs background push. The
/// push is only a wake-up: the app reads nothing from it except that it is a scan
/// request, then runs its normal scan, report and list sync.
public enum OnDemandScan {
    public static let minimumGap: TimeInterval = 60

    public static func isScanRequest(_ userInfo: [AnyHashable: Any]) -> Bool {
        (userInfo["hachiman"] as? [String: Any])?["action"] as? String == "scan"
    }

    /// Hex form of the APNs device token, as the console expects it.
    public static func tokenHex(_ token: Data) -> String { token.map { String(format: "%02x", $0) }.joined() }

    /// Skips a request arriving within a minute of the last on-demand scan.
    public static func shouldRun(lastRun: Date?, now: Date) -> Bool {
        guard let lastRun else { return true }
        return now.timeIntervalSince(lastRun) >= minimumGap || now < lastRun
    }
}
