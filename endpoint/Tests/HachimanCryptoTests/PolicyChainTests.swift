import Foundation
import Testing
import HachimanDomain
import HachimanCrypto
@testable import HachimanPolicy

let repoRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()

struct Fixture {
    let json: JSONValue
    static func load() throws -> Fixture {
        Fixture(json: try StrictJSON.parse(Data(contentsOf: repoRoot.appending(path: "rules/fixtures/policy/chain.json"))))
    }
    var scenarios: [JSONValue] { json["scenarios"]?.arrayValue ?? [] }
    var roots: [String: Data] {
        (json["root_keys"]?.objectValue ?? [:]).compactMapValues { $0.stringValue.flatMap { Data(base64Encoded: $0) } }
    }
}

@Suite("Policy chain (Swift ↔ Python fixture)")
struct PolicyChainTests {
    @Test(arguments: try Fixture.load().scenarios)
    func scenarioMatchesPythonVerifier(_ sc: JSONValue) throws {
        let fx = try Fixture.load()
        let name = sc["name"]!.stringValue!
        let expect = sc["expect"]!
        var state = ChainState(channel: "public", scope: "public", rootKeys: fx.roots)
        let records = sc["records"]!.arrayValue!.map { Data(base64Encoded: $0.stringValue!)! }
        for (i, rec) in records.enumerated() {
            do {
                state = try ChainVerifier.apply(state, envelope: rec)
            } catch let e as ChainError {
                #expect(expect["error"]?.stringValue == e.code.rawValue, "\(name): got \(e.code) at \(i)")
                #expect(expect["at"]?.intValue == Int64(i), "\(name)")
                return
            }
        }
        #expect(expect["error"] == nil, "\(name): expected failure \(String(describing: expect["error"]))")
        #expect(Int64(state.epoch) == expect["epoch"]?.intValue, "\(name)")
        #expect(Int64(state.sequence) == expect["sequence"]?.intValue, "\(name)")
        #expect(state.digest == expect["digest"]?.stringValue, "\(name)")
        if let content = sc["content"]?.stringValue.flatMap({ Data(base64Encoded: $0) }) {
            let now = UTCTimestamp.parseMicros(fx.json["now"]!.stringValue!)!
            do {
                _ = try ChainVerifier.activate(state, envelope: records.last!, content: content, nowMicros: now, agentVersion: "1.0.0")
                #expect(expect["activated"] == .bool(true), "\(name)")
            } catch let e as ChainError {
                #expect(expect["activation_error"]?.stringValue == e.code.rawValue, "\(name): activation \(e.code)")
            }
        }
    }

    @Test(arguments: [Data(), Data("[]".utf8), Data("{}".utf8), Data(#"{"payload":"!!","signature":"x","key_id":"k"}"#.utf8), Data(count: 70 * 1024)])
    func malformedEnvelopesRejected(_ env: Data) throws {
        let fx = try Fixture.load()
        let state = ChainState(channel: "public", scope: "public", rootKeys: fx.roots)
        #expect(throws: ChainError.self) { try ChainVerifier.apply(state, envelope: env) }
    }

    @Test func stateRoundTripsThroughDurableEncoding() throws {
        let fx = try Fixture.load()
        var state = ChainState(channel: "public", scope: "public", rootKeys: fx.roots)
        let happy = fx.scenarios.first { $0["name"] == "happy_path" }!
        for r in happy["records"]!.arrayValue! { state = try ChainVerifier.apply(state, envelope: Data(base64Encoded: r.stringValue!)!) }
        let decoded = try ChainState.decode(state.encoded())
        #expect(decoded == state)
    }

    @Test func sha256AndEd25519Primitives() throws {
        #expect(Digests.sha256Hex(Data("abc".utf8)) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        #expect(Signatures.verifyEd25519(publicKey: Data(count: 31), signature: Data(count: 64), message: Data()) == false)
    }
}
