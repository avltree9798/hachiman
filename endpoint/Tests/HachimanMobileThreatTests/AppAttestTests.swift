import Foundation
import Testing
import HachimanDomain
import HachimanSync
@testable import HachimanMobileThreat

@Suite("App Attest binding (vectors computed by the Python verifier)")
struct AppAttestBindingTests {
    let challenge = Data((0..<32).map { UInt8($0) })
    let body = Data(#"{"platform":"ios"}"#.utf8)

    @Test func attestationHashesTheChallenge() {
        #expect(AppAttestBinding.attestationClientDataHash(challenge: challenge).hex == "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd")
    }

    @Test func assertionCoversChallengeAndExactBody() {
        #expect(AppAttestBinding.clientData(challenge: challenge, body: body).hex ==
                "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd5751c268f50dc0beac6f258bee1be74f2a4d869faf6f3c5a77aad393f90d6459")
        #expect(AppAttestBinding.assertionClientDataHash(challenge: challenge, body: body).hex ==
                "e6aaacc3f9982e67ec177416f248f3a9e8471236af19906ac5b157ef6e208e5a")
    }

    @Test func challengeResponseIsStrictlyParsed() throws {
        let ok = Data(#"{"challenge":"\#(challenge.base64EncodedString())","expires_at":"2026-11-28T12:05:00.000000Z"}"#.utf8)
        #expect(try AppAttestBinding.parseChallenge(ok) == challenge)
        for bad in [#"{}"#, #"{"challenge":"AAAA","expires_at":"x"}"#, #"{"challenge":"!!","expires_at":"x"}"#] {
            #expect(throws: AppAttestBinding.Error.self) { try AppAttestBinding.parseChallenge(Data(bad.utf8)) }
        }
    }
}

@Suite("API client extra headers")
struct APIClientHeaderTests {
    final class Capture: HTTPTransport, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var last: HTTPRequest?
        func send(_ r: HTTPRequest) async throws -> HTTPResponse { lock.withLock { last = r }; return HTTPResponse(status: 200, body: Data("{}".utf8), headers: [:]) }
    }

    @Test func onlyTheAssertionHeaderMayBeAdded() async throws {
        let cap = Capture()
        let api = try APIClient(baseURL: URL(string: "https://h.example")!, transport: cap)
        _ = try await api.post("/api/v1/device/heartbeat", body: ["a": 1], credential: nil, headers: ["X-Hachiman-Assertion": "abc"])
        #expect(cap.last?.headers["X-Hachiman-Assertion"] == "abc")
        await #expect(throws: SyncError.self) {
            _ = try await api.post("/api/v1/device/heartbeat", body: ["a": 1], credential: nil, headers: ["Authorization": "Bearer x"])
        }
    }
}

private extension Data { var hex: String { map { String(format: "%02x", $0) }.joined() } }
