import Foundation
import Testing
import HachimanDomain
@testable import HachimanSync

@Suite("Retry policy (REQ-CLD-019)")
struct RetryPolicyTests {
    @Test func exponentialBackoffWithJitterCappedAtOneHour() {
        let p = RetryPolicy(base: 30, cap: 3600)
        for attempt in 1...20 {
            let d = p.delay(attempt: attempt, retryAfter: nil, random: { $0.upperBound })
            #expect(d <= 3600 && d >= 1)
        }
        #expect(p.delay(attempt: 1, retryAfter: nil, random: { $0.upperBound }) == 30)
        #expect(p.delay(attempt: 3, retryAfter: nil, random: { $0.upperBound }) == 120)
        #expect(p.delay(attempt: 3, retryAfter: nil, random: { $0.lowerBound }) == 1)  // full jitter, at least 1 s
    }

    @Test func respectsRetryAfterButBoundsIt() {
        let p = RetryPolicy(base: 30, cap: 3600)
        #expect(p.delay(attempt: 1, retryAfter: 600, random: { $0.lowerBound }) == 600)
        #expect(p.delay(attempt: 1, retryAfter: 999_999, random: { $0.lowerBound }) == 86_400)
    }

    @Test func heartbeatJitterIsBoundedToTwoMinutes() {
        for _ in 0..<200 {
            let s = Schedule.heartbeatInterval()
            #expect(s >= 15 * 60 && s <= 17 * 60)
        }
    }
}

@Suite("Response classification")
struct ClassificationTests {
    @Test(arguments: [
        (200, SyncOutcome.ok), (401, .credentialRejected), (403, .credentialRejected), (413, .permanent), (422, .permanent),
        (400, .permanent), (409, .permanent), (429, .retry), (500, .retry), (503, .retry),
    ])
    func classifies(_ status: Int, _ expected: SyncOutcome) {
        #expect(SyncOutcome.classify(status: status) == expected)
    }

    @Test func itemResultsMapToDeliveryStates() throws {
        let body = Data(#"{"items":[{"message_id":"a","status":"accepted"},{"message_id":"b","status":"duplicate"},{"message_id":"c","status":"rejected","code":"schema_error","retryable":false},{"message_id":"d","status":"rejected","code":"persistence_failed","retryable":true}]}"#.utf8)
        let results = try ItemResults.parse(body, sent: ["a", "b", "c", "d", "e"])
        #expect(results["a"] == .delivered && results["b"] == .delivered)
        #expect(results["c"] == .permanent("schema_error") && results["d"] == .retry)
        #expect(results["e"] == .retry)  // missing from the receipt is never treated as delivered
    }

    @Test func receiptForUnsentIDsIsIgnored() throws {
        let body = Data(#"{"items":[{"message_id":"zzz","status":"accepted"}]}"#.utf8)
        let results = try ItemResults.parse(body, sent: ["a"])
        #expect(results["zzz"] == nil && results["a"] == .retry)
    }
}

final class FakeTransport: HTTPTransport, @unchecked Sendable {
    var responses: [(Int, Data, [String: String])] = []
    var requests: [HTTPRequest] = []
    func send(_ r: HTTPRequest) async throws -> HTTPResponse {
        requests.append(r)
        let (s, b, h) = responses.isEmpty ? (500, Data(), [:]) : responses.removeFirst()
        return HTTPResponse(status: s, body: b, headers: h)
    }
}

@Suite("API client")
struct ClientTests {
    @Test func requiresHTTPSAndSendsBearerWithoutLeakingIt() async throws {
        #expect(throws: SyncError.self) { try APIClient(baseURL: URL(string: "http://fleet.example")!, transport: FakeTransport()) }
        let t = FakeTransport()
        t.responses = [(200, Data(#"{"received_at":"x"}"#.utf8), [:])]
        let c = try APIClient(baseURL: URL(string: "https://fleet.example")!, transport: t)
        _ = try await c.post("/api/v1/device/heartbeat", body: ["schema_version": 1], credential: Credential(token: "hmd_" + String(repeating: "a", count: 43)))
        let r = t.requests[0]
        #expect(r.url.absoluteString == "https://fleet.example/api/v1/device/heartbeat")
        #expect(r.headers["Authorization"]?.hasPrefix("Bearer hmd_") == true)
        #expect(r.headers["Content-Type"] == "application/json")
        #expect(!String(describing: Credential(token: "hmd_secret")).contains("secret"))
    }

    @Test func rejectsPathsOutsideAPI() throws {
        let c = try APIClient(baseURL: URL(string: "https://fleet.example")!, transport: FakeTransport())
        #expect(throws: SyncError.self) { try c.url(for: "https://evil.example/api/v1/x") }
        #expect(throws: SyncError.self) { try c.url(for: "/api/v1/../admin") }
        #expect(throws: SyncError.self) { try c.url(for: "/other") }
    }

    @Test func redirectPolicyRefusesOffHostRedirects() {
        let d = RedirectGuard(allowedHost: "fleet.example")
        #expect(!d.allows(URL(string: "https://evil.example/api")!))
        #expect(!d.allows(URL(string: "http://fleet.example/api")!))
        #expect(d.allows(URL(string: "https://fleet.example/api/v1/x")!))
    }
}

@Suite("File credential store (REQ-EPT-032)")
struct CredentialStoreTests {
    @Test func storesWithPrivateModesAndRoundTrips() throws {
        var t = Array((NSTemporaryDirectory() + "hachiman-cred-XXXXXX").utf8CString)
        let p = t.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress!) }!
        var r = [CChar](repeating: 0, count: Int(PATH_MAX))
        let root = String(cString: realpath(p, &r)!)
        let store = FileCredentialStore(directory: root + "/svc")
        #expect(try store.load() == nil)
        let cred = Credential(token: "hmd_" + String(repeating: "b", count: 43))
        try store.save(cred, deviceID: "6f1c102b-0000-4000-8000-000000000001")
        let loaded = try store.load()
        #expect(loaded?.credential == cred && loaded?.deviceID == "6f1c102b-0000-4000-8000-000000000001")
        var st = stat()
        lstat(root + "/svc/credential.json", &st)
        #expect(st.st_mode & 0o777 == 0o600)
        try store.remove()
        #expect(try store.load() == nil)
    }

    @Test func rejectsMalformedCredentialFile() throws {
        var t = Array((NSTemporaryDirectory() + "hachiman-cred-XXXXXX").utf8CString)
        let p = t.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress!) }!
        var r = [CChar](repeating: 0, count: Int(PATH_MAX))
        let root = String(cString: realpath(p, &r)!) + "/svc"
        try PrivateFiles.ensurePrivateDirectory(root)
        try PrivateFiles.writeAtomically(Data(#"{"token":"not-a-token","device_id":"x"}"#.utf8), to: root + "/credential.json")
        #expect(throws: SyncError.self) { try FileCredentialStore(directory: root).load() }
    }
}
