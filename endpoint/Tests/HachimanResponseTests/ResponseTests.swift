import CryptoKit
import Foundation
import Testing
import HachimanActions
@testable import HachimanResponse

private func tempDir() -> URL {
    let u = URL(fileURLWithPath: NSTemporaryDirectory()).appending(path: "hachiman-resp-\(UUID().uuidString)")
    try! FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
    return URL(fileURLWithPath: u.path(percentEncoded: false)).resolvingSymlinksInPath()
}
private func sha(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }

@Suite("Process response")
struct ProcessResponseTests {
    func spawnSleeper() throws -> Process {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sleep")
        p.arguments = ["30"]
        try p.run()
        return p
    }

    @Test func killsOnlyTheExactProcessInstance() async throws {
        let p = try spawnSleeper()
        defer { if p.isRunning { p.terminate() } }
        let start = try #require(ProcessResponder.startTimeMicros(pid: p.processIdentifier))
        #expect(throws: ResponseFailure.processMismatch) { try ProcessResponder().kill(pid: p.processIdentifier, expectedStartMicros: start + 1) }
        #expect(p.isRunning)
        try ProcessResponder().kill(pid: p.processIdentifier, expectedStartMicros: start)
        p.waitUntilExit()
        #expect(p.terminationReason == .uncaughtSignal && p.terminationStatus == SIGKILL)
    }

    @Test func refusesProtectedTargets() throws {
        let r = ProcessResponder(protectedPathPrefixes: ["/bin/"])  // /bin/sleep is "ours" for this test
        #expect(throws: ResponseFailure.protectedProcess) { try ProcessResponder().kill(pid: 1, expectedStartMicros: 1) }
        let me = getpid()
        #expect(throws: ResponseFailure.protectedProcess) { try ProcessResponder().kill(pid: me, expectedStartMicros: ProcessResponder.startTimeMicros(pid: me)!) }
        let p = try spawnSleeper()
        defer { p.terminate() }
        // Executables under a protected prefix (Hachiman's own components) are never killed.
        #expect(throws: ResponseFailure.protectedProcess) {
            try r.kill(pid: p.processIdentifier, expectedStartMicros: ProcessResponder.startTimeMicros(pid: p.processIdentifier)!)
        }
    }

    @Test func missingProcessIsReported() {
        #expect(throws: ResponseFailure.processNotFound) { try ProcessResponder().kill(pid: 99_998, expectedStartMicros: 1) }
    }
}

@Suite("File quarantine")
struct QuarantineTests {
    @Test func quarantinesOnlyWhenTheHashMatches() throws {
        let dir = tempDir(), vault = tempDir()
        let file = dir.appending(path: "evil.bin")
        let data = Data("malware".utf8)
        try data.write(to: file)
        let q = FileQuarantine(vault: vault)
        #expect(throws: ResponseFailure.hashMismatch) { try q.quarantine(path: file.path, sha256: sha(Data("other".utf8)), commandID: "c1") }
        #expect(FileManager.default.fileExists(atPath: file.path))
        let rec = try q.quarantine(path: file.path, sha256: sha(data), commandID: "c2")
        #expect(!FileManager.default.fileExists(atPath: file.path))
        let stored = vault.appending(path: rec.storedName)
        #expect(try Data(contentsOf: stored) == data)
        let mode = try FileManager.default.attributesOfItem(atPath: stored.path)[.posixPermissions] as! Int
        #expect(mode & 0o111 == 0 && mode & 0o077 == 0)  // never executable, owner-only
        let meta = try JSONSerialization.jsonObject(with: Data(contentsOf: vault.appending(path: rec.storedName + ".json"))) as! [String: Any]
        #expect(meta["original_path"] as? String == file.path && meta["sha256"] as? String == sha(data) && meta["command_id"] as? String == "c2")
    }

    @Test func refusesSymlinksDirectoriesAndProtectedPaths() throws {
        let dir = tempDir(), vault = tempDir()
        let target = dir.appending(path: "real")
        try Data("x".utf8).write(to: target)
        let link = dir.appending(path: "link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        let q = FileQuarantine(vault: vault)
        #expect(throws: ResponseFailure.notARegularFile) { try q.quarantine(path: link.path, sha256: sha(Data("x".utf8)), commandID: "c") }
        #expect(throws: ResponseFailure.notARegularFile) { try q.quarantine(path: dir.path, sha256: String(repeating: "0", count: 64), commandID: "c") }
        #expect(throws: ResponseFailure.protectedPath) { try q.quarantine(path: "/System/Library/CoreServices/SystemVersion.plist", sha256: String(repeating: "0", count: 64), commandID: "c") }
        #expect(throws: ResponseFailure.notFound) { try q.quarantine(path: dir.appending(path: "nope").path, sha256: String(repeating: "0", count: 64), commandID: "c") }
    }

    @Test func detectsAFileSwappedAfterHashing() throws {
        let dir = tempDir(), vault = tempDir()
        let file = dir.appending(path: "f")
        let good = Data("good".utf8)
        try good.write(to: file)
        // The hook runs between hashing and moving: an attacker swaps the path.
        let q = FileQuarantine(vault: vault, beforeMove: { path in
            try? FileManager.default.removeItem(atPath: path)
            try? Data("swapped".utf8).write(to: URL(fileURLWithPath: path))
        })
        #expect(throws: ResponseFailure.changedDuringQuarantine) { try q.quarantine(path: file.path, sha256: sha(good), commandID: "c") }
        #expect(try Data(contentsOf: file) == Data("swapped".utf8))  // the swapped-in file is left where it was
        #expect(try FileManager.default.contentsOfDirectory(atPath: vault.path).filter { !$0.hasSuffix(".json") }.isEmpty)
    }
}

@Suite("Isolation policy")
struct IsolationPolicyTests {
    let isolated = IsolationState(isolated: true, consoleHost: "hachiman.example.com", allowedAddresses: ["104.21.1.1"], commandID: "c", sinceMicros: 1)

    @Test func notIsolatedAllowsEverything() {
        #expect(IsolationPolicy.allows(FlowFacts(remoteHost: "evil.example", remoteAddress: "1.2.3.4", remotePort: 443, isUDP: false), .open))
    }

    @Test func isolatedAllowsOnlyConsoleDNSDHCPAndLoopback() {
        let allowed = [
            FlowFacts(remoteHost: "hachiman.example.com", remoteAddress: nil, remotePort: 443, isUDP: false),
            FlowFacts(remoteHost: "HACHIMAN.example.com.", remoteAddress: nil, remotePort: 443, isUDP: false),
            FlowFacts(remoteHost: nil, remoteAddress: "104.21.1.1", remotePort: 443, isUDP: false),
            FlowFacts(remoteHost: nil, remoteAddress: "8.8.8.8", remotePort: 53, isUDP: true),
            FlowFacts(remoteHost: nil, remoteAddress: "255.255.255.255", remotePort: 67, isUDP: true),
            FlowFacts(remoteHost: nil, remoteAddress: "127.0.0.1", remotePort: 8080, isUDP: false),
            FlowFacts(remoteHost: nil, remoteAddress: "::1", remotePort: 8080, isUDP: false),
        ]
        for f in allowed { #expect(IsolationPolicy.allows(f, isolated), "\(f)") }
        let blocked = [
            FlowFacts(remoteHost: "evil.example", remoteAddress: "1.2.3.4", remotePort: 443, isUDP: false),
            FlowFacts(remoteHost: "hachiman.example.com.evil.example", remoteAddress: nil, remotePort: 443, isUDP: false),
            FlowFacts(remoteHost: "evilhachiman.example.com", remoteAddress: nil, remotePort: 443, isUDP: false),
            FlowFacts(remoteHost: nil, remoteAddress: "1.2.3.4", remotePort: 53, isUDP: false),   // DNS is UDP-only
            FlowFacts(remoteHost: nil, remoteAddress: nil, remotePort: 443, isUDP: false),
            FlowFacts(remoteHost: "hachiman.example.com", remoteAddress: nil, remotePort: 22, isUDP: false),  // console: 443 only
        ]
        for f in blocked { #expect(!IsolationPolicy.allows(f, isolated), "\(f)") }
    }

    @Test func stateStoreFailsClosedOnCorruption() throws {
        let dir = tempDir()
        let store = IsolationStateStore(path: dir.appending(path: "isolation.json").path)
        #expect(try store.load(fallbackConsoleHost: "c.example") == .open)  // absent: not isolated
        try store.save(isolated)
        #expect(try store.load(fallbackConsoleHost: "c.example") == isolated)
        try Data("{garbage".utf8).write(to: dir.appending(path: "isolation.json"))
        let s = try store.load(fallbackConsoleHost: "c.example")
        #expect(s.isolated && s.consoleHost == "c.example")  // corrupt: stay isolated, console still reachable
    }
}

@Suite("Root trust and the privileged gate")
struct RootTrustTests {
    let pin = PinnedActionKey(keyID: "act-1", publicKey: Data(repeating: 7, count: 32), deploymentID: "dep")

    @Test func pinsOnceAndNeverReplaces() throws {
        let dir = tempDir()
        let trust = RootTrustStore(path: dir.appending(path: "trust.json").path)
        let t = RootTrust(pin: pin, deviceID: "6f1c102b-0000-4000-8000-0000000000aa", consoleHost: "h.example")
        #expect(try trust.pinIfAbsent(t) == t)
        #expect(try trust.pinIfAbsent(t) == t)  // identical is fine
        let other = RootTrust(pin: PinnedActionKey(keyID: "evil", publicKey: Data(repeating: 9, count: 32), deploymentID: "dep"),
                              deviceID: t.deviceID, consoleHost: t.consoleHost)
        #expect(throws: ResponseFailure.trustMismatch) { try trust.pinIfAbsent(other) }
        #expect(try trust.load() == t)
    }

    @Test func replayLedgerIsSingleUseAndPrunes() throws {
        let dir = tempDir()
        let ledger = ReplayLedger(path: dir.appending(path: "seen.json").path)
        #expect(try ledger.claim("a", notAfterMicros: 100, nowMicros: 50))
        #expect(try !ledger.claim("a", notAfterMicros: 100, nowMicros: 60))
        #expect(try ledger.claim("b", notAfterMicros: 100, nowMicros: 60))
        // Entries are kept a day past expiry, then pruned.
        #expect(try ledger.seen("a", nowMicros: 100 + 86_400_000_000 - 1))
        _ = try ledger.claim("c", notAfterMicros: 10_000_000_000_000, nowMicros: 100 + 86_400_000_001)
        #expect(try ledger.seen("a", nowMicros: 100 + 86_400_000_001) == false)
    }
}

@Suite("Privileged gate (shared signed fixture)")
struct PrivilegedGateTests {
    let f: [String: Any]
    init() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        f = try JSONSerialization.jsonObject(with: Data(contentsOf: root.appending(path: "rules/fixtures/actions/commands.json"))) as! [String: Any]
    }
    var trust: RootTrust {
        RootTrust(pin: PinnedActionKey(keyID: f["key_id"] as! String, publicKey: Data(base64Encoded: f["public_key"] as! String)!,
                                       deploymentID: f["deployment_id"] as! String), deviceID: f["device_id"] as! String, consoleHost: "h.example")
    }
    func envelope(_ name: String) throws -> Data {
        let c = (f["cases"] as! [[String: Any]]).first { $0["name"] as? String == name }!
        return try JSONSerialization.data(withJSONObject: c["envelope"]!, options: [.sortedKeys])
    }
    var now: Int64 { Int64(ISO8601DateFormatter().date(from: (f["now_valid"] as! String).replacingOccurrences(of: ".000000", with: ""))!.timeIntervalSince1970) * 1_000_000 }

    @Test func admitsOnceThenRefusesReplayAndForeignTrust() throws {
        let dir = tempDir()
        let gate = PrivilegedGate(trust: RootTrustStore(path: dir.appending(path: "t.json").path), ledger: ReplayLedger(path: dir.appending(path: "l.json").path))
        #expect(throws: ResponseFailure.trustMissing) { try gate.admit(envelope: try envelope("valid_kill"), proposedTrust: nil, nowMicros: now) }
        let cmd = try gate.admit(envelope: try envelope("valid_kill"), proposedTrust: trust, nowMicros: now)
        #expect(cmd.action == .killProcess(pid: 4242, startTimeMicros: 1_764_331_200_000_000))
        #expect(throws: CommandRejection.replayed) { try gate.admit(envelope: try envelope("valid_kill"), proposedTrust: nil, nowMicros: now) }
        #expect(throws: CommandRejection.badSignature) { try gate.admit(envelope: try envelope("tampered_payload"), proposedTrust: nil, nowMicros: now) }
        // A daemon proposing a different key is refused: the root pin never changes.
        let evil = RootTrust(pin: PinnedActionKey(keyID: "act-1", publicKey: Data(repeating: 1, count: 32), deploymentID: trust.pin.deploymentID),
                             deviceID: trust.deviceID, consoleHost: "h.example")
        #expect(throws: ResponseFailure.trustMismatch) { try gate.admit(envelope: try envelope("valid_collect"), proposedTrust: evil, nowMicros: now) }
    }
}

@Suite("Privileged request handler")
struct PrivilegedHandlerTests {
    let g = try! PrivilegedGateTests()

    func request(_ name: String, trust: RootTrust? = nil) throws -> Data {
        let env = try JSONSerialization.jsonObject(with: try g.envelope(name))
        let t = try JSONSerialization.jsonObject(with: JSONEncoder().encode(trust ?? g.trust))
        return try JSONSerialization.data(withJSONObject: ["envelope": env, "trust": t], options: [.sortedKeys])
    }
    func reply(_ d: Data) -> [String: String] { (try? JSONSerialization.jsonObject(with: d)) as? [String: String] ?? [:] }

    @Test func runsOnlyActionsOwnedByThisComponent() throws {
        let dir = tempDir()
        let gate = PrivilegedGate(trust: RootTrustStore(path: dir.appending(path: "t.json").path), ledger: ReplayLedger(path: dir.appending(path: "l.json").path))
        let ran = Box()
        let t0 = g.now
        let sensor = PrivilegedRequestHandler(component: .responder, gate: gate, now: { t0 }) { cmd in ran.add(cmd.action.name); return PrivilegedResult("done") }
        #expect(reply(sensor.handle(try request("valid_kill"))) == ["status": "succeeded", "detail": "done"])
        #expect(reply(sensor.handle(try request("valid_collect")))["detail"] == "wrong_component")
        #expect(reply(sensor.handle(try request("valid_kill")))["detail"] == "replayed")
        #expect(reply(sensor.handle(Data("{}".utf8)))["detail"] == "malformed")
        #expect(reply(sensor.handle(Data(repeating: 0x41, count: 200_000)))["detail"] == "malformed")
        #expect(ran.items == ["kill_process"])
    }

    @Test func mapsResponderFailures() throws {
        let dir = tempDir()
        let gate = PrivilegedGate(trust: RootTrustStore(path: dir.appending(path: "t.json").path), ledger: ReplayLedger(path: dir.appending(path: "l.json").path))
        let t0 = g.now
        let h = PrivilegedRequestHandler(component: .responder, gate: gate, now: { t0 }) { _ in throw ResponseFailure.processMismatch }
        #expect(reply(h.handle(try request("valid_kill"))) == ["status": "failed", "detail": "process_mismatch"])
    }
}

final class Box: @unchecked Sendable {
    private let lock = NSLock()
    private var _items: [String] = []
    func add(_ s: String) { lock.withLock { _items.append(s) } }
    var items: [String] { lock.withLock { _items } }
}

@Suite("Process inventory")
struct ProcessInventoryTests {
    @Test func listsProcessesWithKillableIdentities() throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sleep")
        p.arguments = ["30"]
        try p.run()
        defer { p.terminate() }
        let inv = ProcessInventory.collect()
        let cols = inv["columns"]!.arrayValue!.compactMap(\.stringValue)
        #expect(cols == ["pid", "ppid", "uid", "start_time", "path", "team_id", "signing_id", "platform"])
        let strings = inv["strings"]!.arrayValue!.compactMap(\.stringValue)  // paths / teams / signing IDs, by index
        let rows = inv["processes"]!.arrayValue!
        #expect(rows.count >= 10 && rows.count <= ProcessInventory.maxProcesses)
        let sleeper = try #require(rows.first { $0.arrayValue?.first?.intValue == Int64(p.processIdentifier) }?.arrayValue)
        #expect(sleeper[4].intValue.map { strings[Int($0)] } == "/bin/sleep")
        // Newest first, so a truncated list loses the oldest processes, never the newest.
        let starts = rows.compactMap { $0.arrayValue?[3].intValue }
        #expect(starts == starts.sorted(by: >))
        #expect(sleeper[3].intValue == ProcessResponder.startTimeMicros(pid: p.processIdentifier))  // exactly what kill_process needs
        #expect(sleeper[7] == .bool(true))  // an Apple platform binary
        #expect(inv.canonicalData().count < 250 * 1024)
    }
}
