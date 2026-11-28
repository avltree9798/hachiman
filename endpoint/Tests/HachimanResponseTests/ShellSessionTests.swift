import CryptoKit
import Foundation
import Testing
import HachimanActions
import HachimanDomain
import HachimanSync
@testable import HachimanResponse

let session = "6f1c102b-0000-4000-8000-0000000000dd"
let device = "6f1c102b-0000-4000-8000-0000000000aa"

/// Signs shell input like the console does (test key).
struct Signer {
    let key = Curve25519.Signing.PrivateKey()
    var pin: PinnedActionKey { PinnedActionKey(keyID: "act-1", publicKey: key.publicKey.rawRepresentation, deploymentID: "dep") }
    func input(_ seq: Int64, _ text: String, session s: String = session, tamper: Bool = false) -> Data {
        let payload: JSONValue = ["v": 1, "type": "hachiman.shell.input", "session_id": .string(s), "device_id": .string(device), "seq": .int(seq),
                                  "kind": "data", "data": .string(Data(text.utf8).base64EncodedString()), "cols": .null, "rows": .null,
                                  "issued_at": "2026-11-28T12:00:00.000000Z"]
        let raw = payload.canonicalData()
        let sig = try! key.signature(for: raw)
        let body = tamper ? JSONValue.object(["v": 2]).canonicalData() : raw
        return JSONValue.object(["key_id": "act-1", "payload": .string(body.base64EncodedString()), "signature": .string(sig.base64EncodedString())]).canonicalData()
    }
}

/// Serves scripted input once, records output.
final class FakeShellTransport: ShellTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var pending: [Data]
    private var closeAfterInput: Bool
    private(set) var output = Data()
    private(set) var eof: (Bool, Int32?) = (false, nil)
    private(set) var seqs: [Int64] = []

    init(_ inputs: [Data], close: Bool = false) { pending = inputs; closeAfterInput = close }

    func pollInput(after: Int64) async throws -> (envelopes: [Data], closed: Bool) {
        let (batch, closed) = lock.withLock { () -> ([Data], Bool) in
            let b = pending; pending = []
            return (b, b.isEmpty && closeAfterInput)
        }
        if batch.isEmpty && !closed { try await Task.sleep(for: .milliseconds(50)) }
        return (batch, closed)
    }

    func postOutput(seq: Int64, data: Data, eof: Bool, exitCode: Int32?) async throws {
        lock.withLock {
            seqs.append(seq)
            output.append(data)
            if eof { self.eof = (true, exitCode) }
        }
    }
    var text: String { lock.withLock { String(decoding: output, as: UTF8.self) } }
    var ended: (Bool, Int32?) { lock.withLock { eof } }
    var sequence: [Int64] { lock.withLock { seqs } }
}

@Suite("Live shell session", .serialized)
struct ShellSessionTests {
    let signer = Signer()
    var verifier: ShellInputVerifier { ShellInputVerifier(pin: signer.pin, deviceID: device, sessionID: session) }

    @Test func runsSignedInputAndReportsExit() async throws {
        let t = FakeShellTransport([signer.input(1, "echo hello-$((40+2))\n"), signer.input(2, "exit 3\n")])
        let outcome = await ShellSession(verifier: verifier, transport: t, maxSeconds: 30, command: ["/bin/sh"]).run()
        #expect(outcome == .exited(3))
        #expect(t.text.contains("hello-42"))
        #expect(t.ended.0 && t.ended.1 == 3)
        #expect(t.sequence == Array(1...Int64(t.sequence.count)))  // contiguous output sequence
    }

    @Test func badSignatureAbortsWithoutRunningIt() async throws {
        let t = FakeShellTransport([signer.input(1, "echo should-not-run\n", tamper: true)])
        let outcome = await ShellSession(verifier: verifier, transport: t, maxSeconds: 30, command: ["/bin/sh"]).run()
        #expect(outcome == .refused("bad_signature"))
        #expect(!t.text.contains("should-not-run"))
        #expect(t.ended.0)
    }

    @Test func inputForAnotherSessionAborts() async throws {
        let t = FakeShellTransport([signer.input(1, "id\n", session: "6f1c102b-0000-4000-8000-0000000000ee")])
        #expect(await ShellSession(verifier: verifier, transport: t, maxSeconds: 30, command: ["/bin/sh"]).run() == .refused("wrong_session"))
    }

    @Test func consoleCloseEndsTheShell() async throws {
        let t = FakeShellTransport([signer.input(1, "sleep 30\n")], close: true)
        let start = Date()
        #expect(await ShellSession(verifier: verifier, transport: t, maxSeconds: 30, command: ["/bin/sh"]).run() == .closedByConsole)
        #expect(Date().timeIntervalSince(start) < 10)
    }

    @Test func timeLimitEndsTheShell() async throws {
        let t = FakeShellTransport([signer.input(1, "sleep 30\n")])
        #expect(await ShellSession(verifier: verifier, transport: t, maxSeconds: 1, command: ["/bin/sh"]).run() == .timedOut)
    }

    @Test func optInRequiresARootOwnedFile() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory()).appending(path: "optin-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let flag = dir.appending(path: "shell-allowed").path
        #expect(!ShellOptIn(path: flag).isAllowed)                       // absent
        FileManager.default.createFile(atPath: flag, contents: Data())
        #expect(ShellOptIn(path: flag).isAllowed == (geteuid() == 0))   // owned by us: only valid when we are root
        #expect(ShellOptIn(path: flag, requiredOwner: geteuid()).isAllowed)
        chmod(flag, 0o666)
        #expect(!ShellOptIn(path: flag, requiredOwner: geteuid()).isAllowed)  // writable by others: refused
    }
}

@Suite("Live shell console transport")
struct ConsoleShellTransportTests {
    final class Fake: HTTPTransport, @unchecked Sendable {
        private let lock = NSLock()
        var responses: [(Int, String)]
        private(set) var urls: [String] = []
        init(_ r: [(Int, String)]) { responses = r }
        func send(_ r: HTTPRequest) async throws -> HTTPResponse {
            let (s, b) = lock.withLock { urls.append(r.url.absoluteString); return responses.removeFirst() }
            return HTTPResponse(status: s, body: Data(b.utf8), headers: [:])
        }
    }

    @Test func pollsAndPostsWithinTheSession() async throws {
        let fake = Fake([(200, #"{"closed":false,"items":[{"key_id":"k","payload":"cA==","signature":"cw=="}]}"#), (200, "{}"), (404, "{}")])
        let t = ConsoleShellTransport(api: try APIClient(baseURL: URL(string: "https://h.example")!, transport: fake),
                                      credential: Credential(token: "hmd_" + String(repeating: "c", count: 43)), sessionID: session)
        let (envs, closed) = try await t.pollInput(after: 3)
        #expect(envs.count == 1 && !closed)
        try await t.postOutput(seq: 1, data: Data("hi".utf8), eof: false, exitCode: nil)
        #expect(fake.urls[0] == "https://h.example/api/v1/device/shell/\(session)/input?after=3&wait=9")
        #expect(fake.urls[1] == "https://h.example/api/v1/device/shell/\(session)/output")
        #expect(try await t.pollInput(after: 3).closed)  // session gone: end the shell
    }
}
