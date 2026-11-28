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

@Suite("On-demand scan push")
struct OnDemandScanTests {
    @Test func recognisesOnlyScanRequests() {
        #expect(OnDemandScan.isScanRequest(["aps": ["content-available": 1], "hachiman": ["action": "scan", "request_id": "x"]]))
        #expect(!OnDemandScan.isScanRequest(["aps": ["content-available": 1]]))
        #expect(!OnDemandScan.isScanRequest(["hachiman": ["action": "kill"]]))
        #expect(!OnDemandScan.isScanRequest(["hachiman": "scan"]))
    }

    @Test func tokenIsLowercaseHex() {
        #expect(OnDemandScan.tokenHex(Data([0x00, 0xab, 0xff])) == "00abff")
    }

    @Test func ignoresRepeatsWithinAMinute() {
        let t = Date(timeIntervalSince1970: 1_000_000)
        #expect(OnDemandScan.shouldRun(lastRun: nil, now: t))
        #expect(!OnDemandScan.shouldRun(lastRun: t, now: t.addingTimeInterval(30)))
        #expect(OnDemandScan.shouldRun(lastRun: t, now: t.addingTimeInterval(61)))
    }
}
