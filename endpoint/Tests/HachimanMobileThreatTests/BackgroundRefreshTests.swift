import Foundation
import Testing
@testable import HachimanMobileThreat

@Suite("Background refresh")
struct BackgroundRefreshTests {
    @Test func asksForTheShortestIntervalIOSAllows() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        #expect(BackgroundRefresh.earliestBegin(after: now) == now.addingTimeInterval(15 * 60))
    }

    @Test func reportsEachScanOnce() {
        var gate = ReportGate()
        let scan = Date(timeIntervalSince1970: 1)
        let first = gate.shouldReport(scanAt: scan)
        let again = gate.shouldReport(scanAt: scan)  // same scan seen again (foreground and background)
        let next = gate.shouldReport(scanAt: scan.addingTimeInterval(1))
        let none = gate.shouldReport(scanAt: nil)
        #expect(first && !again && next && !none)
    }
}
