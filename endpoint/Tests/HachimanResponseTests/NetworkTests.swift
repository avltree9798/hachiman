import Foundation
import Testing
import HachimanActions
@testable import HachimanResponse

@Suite("Network blocklist and verdicts")
struct NetworkVerdictTests {
    let list = Blocklist(domains: ["evil.example", "Bad.Test."], addresses: ["203.0.113.9", "2001:db8::bad"])

    @Test func domainsMatchThemselvesAndSubdomainsOnly() {
        #expect(list.blocks(host: "evil.example", address: nil))
        #expect(list.blocks(host: "cdn.EVIL.example.", address: nil))
        #expect(list.blocks(host: "x.bad.test", address: nil))
        #expect(!list.blocks(host: "notevil.example", address: nil))
        #expect(!list.blocks(host: "evil.example.com", address: nil))
        #expect(list.blocks(host: nil, address: "203.0.113.9"))
        #expect(list.blocks(host: nil, address: "2001:db8::bad"))
        #expect(!list.blocks(host: nil, address: "203.0.113.10"))
    }

    @Test func invalidEntriesAreDroppedNotTrusted() {
        let l = Blocklist(domains: ["", "*", ".", "a..b", String(repeating: "a", count: 300), "ok.example"], addresses: ["not-an-ip", "1.2.3.4"])
        #expect(l.domains == ["ok.example"] && l.addresses == ["1.2.3.4"])
    }

    @Test func isolationWinsOverEverythingElse() {
        let iso = IsolationState(isolated: true, consoleHost: "console.example", allowedAddresses: [], commandID: nil, sinceMicros: 0)
        let consoleFlow = FlowFacts(remoteHost: "console.example", remoteAddress: nil, remotePort: 443, isUDP: false)
        #expect(NetworkVerdict.decide(consoleFlow, isolation: iso, blocklist: list) == .allow)
        #expect(NetworkVerdict.decide(FlowFacts(remoteHost: "apple.com", remoteAddress: nil, remotePort: 443, isUDP: false), isolation: iso, blocklist: list) == .dropIsolated)
        let evil = FlowFacts(remoteHost: "evil.example", remoteAddress: nil, remotePort: 443, isUDP: false)
        #expect(NetworkVerdict.decide(evil, isolation: .open, blocklist: list) == .dropBlocked)
        #expect(NetworkVerdict.decide(FlowFacts(remoteHost: "apple.com", remoteAddress: nil, remotePort: 443, isUDP: false), isolation: .open, blocklist: list) == .allow)
    }
}

@Suite("Flow ring")
struct FlowRingTests {
    func rec(_ i: Int) -> FlowRecord {
        FlowRecord(atMicros: Int64(i), pid: Int32(i), app: "com.example.app", remoteHost: "h\(i).example", remoteAddress: nil, remotePort: 443, proto: "tcp", verdict: "allow")
    }

    @Test func drainsOnceAndStaysBounded() {
        let ring = FlowRing(capacity: 3)
        for i in 1...5 { ring.append(rec(i)) }
        let (flows, dropped) = ring.drain()
        #expect(flows.map(\.pid) == [3, 4, 5] && dropped == 2)
        #expect(ring.drain().flows.isEmpty)
    }
}

@Suite("Signed policy delivered to the network filter")
struct PrivilegedConfigTests {
    let g = try! PrivilegedGateTests()

    func request(_ name: String, trust: RootTrust? = nil) throws -> Data {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let f = try JSONSerialization.jsonObject(with: Data(contentsOf: root.appending(path: "rules/fixtures/actions/commands.json"))) as! [String: Any]
        let env = (f["configs"] as! [[String: Any]]).first { $0["name"] as? String == name }!["envelope"]!
        let t = try JSONSerialization.jsonObject(with: JSONEncoder().encode(trust ?? g.trust))
        return try JSONSerialization.data(withJSONObject: ["envelope": env, "trust": t], options: [.sortedKeys])
    }
    func reply(_ d: Data) -> [String: String] { (try? JSONSerialization.jsonObject(with: d)) as? [String: String] ?? [:] }
    var configNow: Int64 { Int64(ISO8601DateFormatter().date(from: "2026-11-28T12:06:00Z")!.timeIntervalSince1970) * 1_000_000 }

    @Test func appliesVerifiedPoliciesInOrderOnly() throws {
        let dir = tempDir()
        let applied = BlocklistBox()
        let t0 = configNow
        let h = PrivilegedConfigHandler(trust: RootTrustStore(path: dir.appending(path: "t.json").path),
                                        statePath: dir.appending(path: "config-state.json").path, now: { t0 }) { applied.set(Blocklist(domains: $0.blockedDomains, addresses: $0.blockedIPs)) }
        #expect(reply(h.handle(try request("newer")))["status"] == "succeeded")
        #expect(applied.value == Blocklist(domains: ["evil.example"], addresses: ["203.0.113.9"]))
        #expect(reply(h.handle(try request("valid")))["detail"] == "replayed")  // older: refused
        #expect(reply(h.handle(try request("other_device")))["detail"] == "wrong_device")
        // Survives a restart: the last applied issue time is persisted.
        let h2 = PrivilegedConfigHandler(trust: RootTrustStore(path: dir.appending(path: "t.json").path),
                                         statePath: dir.appending(path: "config-state.json").path, now: { t0 }) { _ in }
        #expect(reply(h2.handle(try request("valid")))["detail"] == "replayed")
    }

    @Test func refusesAForeignKey() throws {
        let dir = tempDir()
        let h = PrivilegedConfigHandler(trust: RootTrustStore(path: dir.appending(path: "t.json").path),
                                        statePath: dir.appending(path: "s.json").path, now: { 0 }) { _ in }
        _ = h.handle(try request("newer"))  // pins the genuine trust
        let evil = RootTrust(pin: PinnedActionKey(keyID: "act-1", publicKey: Data(repeating: 1, count: 32), deploymentID: g.trust.pin.deploymentID),
                             deviceID: g.trust.deviceID, consoleHost: "h.example")
        #expect(reply(h.handle(try request("newer", trust: evil)))["detail"] == "trust_mismatch")
    }
}

final class BlocklistBox: @unchecked Sendable {
    private let lock = NSLock()
    private var v = Blocklist.empty
    func set(_ b: Blocklist) { lock.withLock { v = b } }
    var value: Blocklist { lock.withLock { v } }
}
