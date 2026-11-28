import Foundation
import Testing
import HachimanDomain
import HachimanIPC
import HachimanStore
import HachimanSync
@testable import HachimanDaemonCore

private func alertMatch(_ id: String) -> MatchRecord {
    MatchRecord(ruleID: "EXEC-001", ruleVersion: 1, severity: .medium, confidence: .low, summary: "=HYPERLINK(\"http://evil\")",
                deviceID: "d", originalEventID: id, occurredAtMicros: 1_795_773_600_000_000, dedupWindowSeconds: 3600,
                identities: ["process.executable_path:/Users/alice/x"], evidence: [], coverage: nil)
}

@Suite("UI request handler (authorisation, redaction)")
struct UIRequestHandlerTests {
    func handler() throws -> (UIRequestHandler, LocalStore) {
        let store = try LocalStore.inMemory()
        let status = ProtectionState(status: .unprotected, reasons: [.fdaMissing], evaluatedAtMicros: 0, lastVerifiedMicros: nil, fdaRemainingSeconds: 0)
        return (UIRequestHandler(store: store, statusProvider: { status }, adminCheck: { $0 == 501 }, readerCheck: { $0 == 501 || $0 == 502 }), store)
    }

    @Test func statusNeverClaimsProtectionWithoutEvidence() async throws {
        let (h, _) = try handler()
        let out = try await h.handle(.status, peerUID: 502)
        #expect(out["status"] == "unprotected" && out["scope"] == "detection_only")
        #expect(out["reasons"]?.arrayValue?.contains("fda_missing") == true)
    }

    @Test func mutationsRequireAdminAndReadsRequireAuthorisedUser() async throws {
        let (h, store) = try handler()
        let r = try store.recordMatch(alertMatch("e1"))
        await #expect(throws: HandlerError.forbidden) { try await h.handle(.setAlertStatus(alertID: r.alertID, status: .acknowledged, reason: nil), peerUID: 502) }
        await #expect(throws: HandlerError.forbidden) { try await h.handle(.deleteLocalData, peerUID: 502) }
        await #expect(throws: HandlerError.forbidden) { try await h.handle(.status, peerUID: 503) }
        _ = try await h.handle(.setAlertStatus(alertID: r.alertID, status: .acknowledged, reason: nil), peerUID: 501)
        #expect(try store.alert(r.alertID)?.status == .acknowledged)
    }

    @Test func csvExportEscapesFormulaPrefixesAndRedactsPaths() async throws {
        let (h, store) = try handler()
        _ = try store.recordMatch(alertMatch("e1"))
        let out = try await h.handle(.exportAlerts(format: .csv), peerUID: 501)
        let csv = try #require(out["csv"]?.stringValue)
        #expect(csv.contains("'=HYPERLINK"))
        #expect(!csv.contains("alice"))
    }

    @Test func listAlertsIsBounded() async throws {
        let (h, store) = try handler()
        for i in 0..<5 {
            var m = alertMatch("e\(i)")
            m = MatchRecord(ruleID: m.ruleID, ruleVersion: 1, severity: .low, confidence: .low, summary: "s", deviceID: "d", originalEventID: "e\(i)",
                            occurredAtMicros: m.occurredAtMicros + Int64(i) * 3_600_000_000, dedupWindowSeconds: 3600, identities: ["x"], evidence: [], coverage: nil)
            _ = try store.recordMatch(m)
        }
        let out = try await h.handle(.listAlerts(status: nil, limit: 2, cursor: nil), peerUID: 502)
        #expect(out["items"]?.arrayValue?.count == 2 && out["next_cursor"]?.stringValue != nil)
        let next = try await h.handle(.listAlerts(status: nil, limit: 2, cursor: out["next_cursor"]!.stringValue), peerUID: 502)
        #expect(next["items"]?.arrayValue?.count == 2)
    }
}

@Suite("Fleet requests through the UI handler")
struct FleetHandlerTests {
    @Test func enrolNeedsAdminAndErrorsAreFixedCodes() async throws {
        let store = try LocalStore.inMemory()
        let t = ScriptedTransport()
        let fleet = FleetLink(store: store, credentials: FileCredentialStore(directory: tempServiceDir()), transportFactory: { _ in t },
                              agentVersion: "1.0.0", osVersion: "26.1")
        let status = ProtectionState(status: .unprotected, reasons: [], evaluatedAtMicros: 0, lastVerifiedMicros: nil, fdaRemainingSeconds: 0)
        let h = UIRequestHandler(store: store, statusProvider: { status }, adminCheck: { $0 == 501 }, readerCheck: { $0 == 502 }, fleet: fleet)
        let token = try #require(FleetToken("hme_" + String(repeating: "a", count: 43)))
        await #expect(throws: HandlerError.forbidden) { try await h.handle(.fleetEnrol(token: token), peerUID: 502) }
        await #expect(throws: HandlerError.forbidden) { try await h.handle(.fleetConfigure(baseURL: "https://x.example"), peerUID: 502) }
        #expect(try await h.handle(.fleetStatus, peerUID: 502)["enrolled"] == .bool(false))

        #expect(try await h.handle(.fleetEnrol(token: token), peerUID: 501) == ["ok": false, "error": "not_configured"])
        #expect(try await h.handle(.fleetConfigure(baseURL: "https://hachiman.example.com"), peerUID: 501) == ["ok": true])
        t.responses = [(500, #"{"error":{"message":"SECRET server detail"}}"#)]
        let out = try await h.handle(.fleetEnrol(token: token), peerUID: 501)
        #expect(out == ["ok": false, "error": "http_500"])
        #expect(!out.canonicalString.contains("SECRET"))
    }
}
