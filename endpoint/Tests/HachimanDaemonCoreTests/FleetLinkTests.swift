import Foundation
import Testing
import HachimanDomain
import HachimanStore
import HachimanSync
@testable import HachimanDaemonCore

final class ScriptedTransport: HTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    var responses: [(Int, String)] = []
    private(set) var requests: [HTTPRequest] = []
    func send(_ r: HTTPRequest) async throws -> HTTPResponse {
        let next: (Int, String)? = lock.withLock {
            requests.append(r)
            return responses.isEmpty ? nil : responses.removeFirst()
        }
        guard let (s, b) = next else { throw URLError(.notConnectedToInternet) }
        return HTTPResponse(status: s, body: Data(b.utf8), headers: [:])
    }
    func body(_ i: Int) -> JSONValue? { requests[i].body.flatMap { try? StrictJSON.parse($0) } }
}

func tempServiceDir() -> String {
    var t = Array((NSTemporaryDirectory() + "hachiman-fleet-XXXXXX").utf8CString)
    let p = t.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress!) }!
    var r = [CChar](repeating: 0, count: Int(PATH_MAX))
    return String(cString: realpath(p, &r)!) + "/svc"
}

let goodCredential = "hmd_" + String(repeating: "c", count: 43)
let deviceUUID = "6f1c102b-0000-4000-8000-0000000000aa"

func makeLink(_ t: ScriptedTransport, store: LocalStore? = nil) throws -> FleetLink {
    FleetLink(store: try store ?? LocalStore.inMemory(), credentials: FileCredentialStore(directory: tempServiceDir()),
              transportFactory: { _ in t }, agentVersion: "1.0.0", osVersion: "26.1")
}

@Suite("Fleet link: configure, enrol, heartbeat, upload")
struct FleetLinkTests {
    @Test func configureValidatesBaseURLAndRefusesChangeWhileEnrolled() async throws {
        let t = ScriptedTransport()
        let link = try makeLink(t)
        await #expect(throws: FleetError.self) { try await link.configure(baseURL: "http://insecure.example") }
        await #expect(throws: FleetError.self) { try await link.configure(baseURL: "https://u:p@host.example") }
        try await link.configure(baseURL: "https://hachiman.example.com/")
        #expect(await link.status().baseURL == "https://hachiman.example.com")
        t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)"}"#)]
        try await link.enrol(token: "hme_" + String(repeating: "a", count: 43))
        await #expect(throws: FleetError.alreadyEnrolled) { try await link.configure(baseURL: "https://other.example.com") }
    }

    @Test func enrolSendsTokenOnceAndStoresOnlyTheCredential() async throws {
        let t = ScriptedTransport()
        t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)","credential_expires_at":"x"}"#)]
        let link = try makeLink(t)
        try await link.configure(baseURL: "https://hachiman.example.com")
        let token = "hme_" + String(repeating: "a", count: 43)
        try await link.enrol(token: token)
        #expect(t.requests[0].url.path == "/api/v1/devices/enrol")
        #expect(t.body(0)?["platform"] == "macos" && t.body(0)?["token"] == .string(token))
        #expect(t.requests[0].headers["Authorization"] == nil)
        let st = await link.status()
        #expect(st.enrolled && st.deviceID == deviceUUID)
        #expect(!(String(describing: st).contains("hmd_")))
    }

    @Test func enrolRejectsMalformedTokenWithoutNetwork() async throws {
        let t = ScriptedTransport()
        let link = try makeLink(t)
        try await link.configure(baseURL: "https://hachiman.example.com")
        await #expect(throws: FleetError.self) { try await link.enrol(token: "not-a-token") }
        #expect(t.requests.isEmpty)
    }

    @Test func enrolMapsServerErrors() async throws {
        let t = ScriptedTransport()
        t.responses = [(401, #"{"error":{"code":"unauthenticated","message":"x","request_id":"r"}}"#)]
        let link = try makeLink(t)
        try await link.configure(baseURL: "https://hachiman.example.com")
        await #expect(throws: FleetError.tokenRejected) { try await link.enrol(token: "hme_" + String(repeating: "a", count: 43)) }
        #expect(await link.status().enrolled == false)
    }

    @Test func heartbeatCarriesProtectionStateAndFDAValidity() async throws {
        let t = ScriptedTransport()
        t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)"}"#), (200, #"{"received_at":"x"}"#)]
        let link = try makeLink(t)
        try await link.configure(baseURL: "https://hachiman.example.com")
        try await link.enrol(token: "hme_" + String(repeating: "a", count: 43))
        let state = ProtectionState(status: .unprotected, reasons: [.extensionNotInstalled], evaluatedAtMicros: 0, lastVerifiedMicros: nil, fdaRemainingSeconds: 0)
        try await link.heartbeat(state: state, coverage: ["process.exec": "unavailable"])
        let hb = try #require(t.body(1))
        #expect(t.requests[1].headers["Authorization"] == "Bearer " + goodCredential)
        #expect(hb["platform"] == "macos" && hb["protection_status"] == "unprotected")
        #expect(hb["reason_codes"] == ["extension_not_installed"])
        #expect(hb["permission"]?["fda_state"] == "unknown" && hb["permission"]?["remaining_validity_seconds"] == 0)
    }

    @Test func uploadsOutboxAndHonoursPerItemReceipts() async throws {
        let store = try LocalStore.inMemory()
        _ = try store.recordMatch(MatchRecord(ruleID: "EXEC-001", ruleVersion: 1, severity: .medium, confidence: .low, summary: "s",
                                              deviceID: "d", originalEventID: "e1", occurredAtMicros: 1_795_773_600_000_000,
                                              dedupWindowSeconds: 3600, identities: ["x"], evidence: [], coverage: nil))
        let t = ScriptedTransport()
        t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)"}"#)]
        let link = try makeLink(t, store: store)
        try await link.configure(baseURL: "https://hachiman.example.com")
        try await link.enrol(token: "hme_" + String(repeating: "a", count: 43))
        let pending = try store.outboxMessages(state: .pending)
        t.responses = [(200, #"{"items":[{"message_id":"\#(pending[0].messageID)","status":"accepted"}]}"#)]
        let n = try await link.uploadOutbox(nowMicros: Int64.max / 2)
        #expect(n == 1)
        let item = try #require(t.body(1)?["items"]?.arrayValue?.first)
        #expect(item["payload_digest"] == .string(pending[0].payloadDigest))
        #expect(try store.outboxMessages(state: .delivered).count == 1)
    }

    @Test func revokedCredentialPausesSync() async throws {
        let t = ScriptedTransport()
        t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)"}"#), (401, "{}")]
        let link = try makeLink(t)
        try await link.configure(baseURL: "https://hachiman.example.com")
        try await link.enrol(token: "hme_" + String(repeating: "a", count: 43))
        let state = ProtectionState(status: .protected, reasons: [], evaluatedAtMicros: 0, lastVerifiedMicros: 0, fdaRemainingSeconds: 200)
        await #expect(throws: FleetError.credentialRejected) { try await link.heartbeat(state: state, coverage: [:]) }
        #expect(await link.status().paused)
        let before = t.requests.count
        await #expect(throws: FleetError.paused) { try await link.heartbeat(state: state, coverage: [:]) }
        #expect(t.requests.count == before)  // no further traffic with a rejected credential
    }

    @Test func unenrolRemovesCredential() async throws {
        let t = ScriptedTransport()
        t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)"}"#)]
        let link = try makeLink(t)
        try await link.configure(baseURL: "https://hachiman.example.com")
        try await link.enrol(token: "hme_" + String(repeating: "a", count: 43))
        try await link.unenrol()
        #expect(await link.status().enrolled == false)
    }
}

@Suite("Graceful unenrol")
struct GracefulUnenrolTests {
    @Test func tellsTheConsoleThenForgetsTheCredentialEvenIfOffline() async throws {
        for online in [true, false] {
            let t = ScriptedTransport()
            let link = try makeLink(t)
            try await link.configure(baseURL: "https://hachiman.example.com")
            t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)"}"#)]
            try await link.enrol(token: "hme_" + String(repeating: "a", count: 43))
            if online { t.responses = [(200, "{}")] }
            try await link.unenrol()
            #expect(t.requests.last?.url.path == "/api/v1/device/unenrol")
            #expect(await link.status().enrolled == false)
        }
    }
}
