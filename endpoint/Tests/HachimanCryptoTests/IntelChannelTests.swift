import CryptoKit
import Foundation
import Testing
import HachimanDomain
import HachimanCrypto
@testable import HachimanPolicy

/// Builds signed chain records the same way scripts/sign_policy.py does.
struct IntelSigner {
    let id: String
    let key: Curve25519.Signing.PrivateKey
    init(_ id: String, seed: UInt8) {
        self.id = id
        key = try! Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: seed, count: 32))
    }
    var publicB64: String { key.publicKey.rawRepresentation.base64EncodedString() }

    func envelope(_ payload: [String: Any]) -> (line: Data, digest: String) {
        let raw = try! JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys, .withoutEscapingSlashes])
        let sig = try! key.signature(for: raw)
        let env = try! JSONSerialization.data(withJSONObject: ["key_id": id, "payload": raw.base64EncodedString(), "signature": sig.base64EncodedString()],
                                              options: [.sortedKeys])
        return (env, Digests.sha256Hex(raw))
    }
}

struct IntelChain {
    let root = IntelSigner("intel-root-1", seed: 0x41)
    let op = IntelSigner("intel-op-1", seed: 0x42)
    var trust: IntelTrust { IntelTrust(channel: "public-intel", scope: "public", rootKeys: [root.id: root.key.publicKey.rawRepresentation], baseURL: nil) }

    func manifest(seq: Int, pred: String?, content: Data, expires: String = "2027-01-01T00:00:00Z") -> (line: Data, digest: String) {
        op.envelope([
            "type": "hachiman.manifest.v1", "channel": "public-intel", "scope": "public", "epoch": 1, "sequence": seq,
            "predecessor_digest": pred.map { $0 as Any } ?? NSNull(), "issued_at": "2026-11-01T00:00:00Z", "expires_at": expires,
            "min_agent_version": "1.0.0", "content_digest": Digests.sha256Hex(content), "content_size": content.count, "key_id": op.id,
        ])
    }
    func transition(initial: String, signer: IntelSigner? = nil) -> (line: Data, digest: String) {
        (signer ?? root).envelope([
            "type": "hachiman.epoch_transition.v1", "channel": "public-intel", "scope": "public", "previous_epoch": 0, "epoch": 1,
            "key_id": op.id, "public_key": op.publicB64, "revoked_key_ids": [], "initial_manifest_digest": initial,
        ])
    }
    static func jsonl(_ lines: [Data]) -> Data { Data(lines.map { String(decoding: $0, as: UTF8.self) }.joined(separator: "\n").utf8) + Data("\n".utf8) }
}

@Suite("Signed threat-data channel")
struct IntelChannelTests {
    let now = UTCTimestamp.parseMicros("2026-11-28T00:00:00Z")!
    let c1 = Data(#"{"pack":1}"#.utf8), c2 = Data(#"{"pack":2}"#.utf8)

    func history(_ chain: IntelChain) -> (Data, Data) {
        let m1 = chain.manifest(seq: 1, pred: nil, content: c1)
        let t1 = chain.transition(initial: m1.digest)
        let m2 = chain.manifest(seq: 2, pred: m1.digest, content: c2)
        return (IntelChain.jsonl([t1.line, m1.line, m2.line]), IntelChain.jsonl([t1.line, m1.line]))
    }

    @Test func activatesTheHeadContentFromAFreshState() throws {
        let chain = IntelChain()
        let (full, _) = history(chain)
        let out = try IntelSync.update(chain.trust.initialState, history: full, content: c2, nowMicros: now, agentVersion: "1.0.0")
        #expect(out.bundle.content == c2)
        #expect(out.state.sequence == 2)
    }

    @Test func advancesFromAPersistedStateOverTheFullHistory() throws {
        let chain = IntelChain()
        let (full, first) = history(chain)
        let s1 = try IntelSync.update(chain.trust.initialState, history: first, content: c1, nowMicros: now, agentVersion: "1.0.0").state
        let s2 = try IntelSync.update(s1, history: full, content: c2, nowMicros: now, agentVersion: "1.0.0")
        #expect(s2.state.sequence == 2)
    }

    @Test func refusesOlderHistoryAfterAdvancing() throws {
        let chain = IntelChain()
        let (full, first) = history(chain)
        let s2 = try IntelSync.update(chain.trust.initialState, history: full, content: c2, nowMicros: now, agentVersion: "1.0.0").state
        // A mirror serving yesterday's files can't roll the device back.
        #expect(throws: ChainError(.notHead)) {
            try IntelSync.update(s2, history: first, content: c1, nowMicros: now, agentVersion: "1.0.0")
        }
    }

    @Test func refusesContentThatDoesntMatchTheSignedHead() {
        let chain = IntelChain()
        let (full, _) = history(chain)
        #expect(throws: ChainError(.contentDigest)) {
            try IntelSync.update(chain.trust.initialState, history: full, content: Data(#"{"pack":"evil"}"#.utf8), nowMicros: now, agentVersion: "1.0.0")
        }
    }

    @Test func refusesAHistorySignedByAnUnknownRoot() {
        let chain = IntelChain()
        let m1 = chain.manifest(seq: 1, pred: nil, content: c1)
        let forged = chain.transition(initial: m1.digest, signer: IntelSigner("intel-root-1", seed: 0x66))
        #expect(throws: ChainError(.badSignature)) {
            try IntelSync.update(chain.trust.initialState, history: IntelChain.jsonl([forged.line, m1.line]), content: c1, nowMicros: now, agentVersion: "1.0.0")
        }
    }

    @Test func refusesExpiredData() {
        let chain = IntelChain()
        let m1 = chain.manifest(seq: 1, pred: nil, content: c1, expires: "2026-11-20T00:00:00Z")
        let t1 = chain.transition(initial: m1.digest)
        #expect(throws: ChainError(.expired)) {
            try IntelSync.update(chain.trust.initialState, history: IntelChain.jsonl([t1.line, m1.line]), content: c1, nowMicros: now, agentVersion: "1.0.0")
        }
    }

    @Test(arguments: [Data(), Data("not json\n".utf8), Data(count: IntelSync.maxHistoryBytes + 1)])
    func refusesMalformedHistory(_ h: Data) {
        let chain = IntelChain()
        #expect(throws: ChainError.self) { try IntelSync.update(chain.trust.initialState, history: h, content: c1, nowMicros: now, agentVersion: "1.0.0") }
    }

    @Test func trustAnchorParsing() throws {
        let ok = try IntelTrust.load(Data(#"{"channel":"public-intel","scope":"public","base_url":"https://github.com/o/r/releases/download/intel/","root_keys":{"intel-root-1":"\#(IntelChain().root.publicB64)"}}"#.utf8))
        #expect(ok?.rootKeys.count == 1)
        #expect(ok?.baseURL?.host == "github.com")
        // No root keys yet: the channel is simply not configured.
        #expect(try IntelTrust.load(Data(#"{"channel":"public-intel","scope":"public","base_url":null,"root_keys":{}}"#.utf8)) == nil)
        #expect(throws: ChainError.self) { try IntelTrust.load(Data(#"{"channel":"x","scope":"public","base_url":"http://insecure/","root_keys":{}}"#.utf8)) }
        #expect(throws: ChainError.self) { try IntelTrust.load(Data(#"{"root_keys":{"k":"short"}}"#.utf8)) }
    }
}

@Suite("Threat-data channel: Python publisher ↔ Swift verifier")
struct IntelPublisherInteropTests {
    @Test func historySignedByThePublisherVerifiesOnDevice() throws {
        let dir = repoRoot.appending(path: "rules/fixtures/intel")
        let trust = try #require(try IntelTrust.load(Data(contentsOf: dir.appending(path: "trust.json"))))
        let content = try Data(contentsOf: dir.appending(path: "iocs.json"))
        let out = try IntelSync.update(trust.initialState, history: Data(contentsOf: dir.appending(path: "history.jsonl")), content: content,
                                       nowMicros: UTCTimestamp.parseMicros("2026-11-29T00:00:00Z")!, agentVersion: "1.0.0")
        #expect(out.state.sequence == 2)
        #expect(out.bundle.content == content)
    }
}
