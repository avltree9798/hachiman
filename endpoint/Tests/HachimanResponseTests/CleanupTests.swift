import CryptoKit
import Foundation
import Testing
import HachimanDomain
@testable import HachimanActions
@testable import HachimanResponse

@Suite("Clean-up actions", .serialized)
struct CleanupTests {
    func tmp() throws -> URL {
        let d = FileManager.default.temporaryDirectory.appending(path: "hm-cleanup-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }
    func sha(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }
    func plist(_ label: String) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: ["Label": label, "ProgramArguments": ["/tmp/evil"]], format: .xml, options: 0)
    }

    final class Calls: @unchecked Sendable {
        let lock = NSLock()
        var args: [[String]] = []
        func add(_ a: [String]) { lock.withLock { args.append(a) } }
    }

    @Test func removesALaunchDaemonIntoTheVault() throws {
        let root = try tmp()
        let daemons = root.appending(path: "LaunchDaemons")
        try FileManager.default.createDirectory(at: daemons, withIntermediateDirectories: true)
        let data = try plist("com.evil.persist")
        let path = daemons.appending(path: "com.evil.persist.plist").path
        try data.write(to: URL(fileURLWithPath: path))
        let calls = Calls()
        let removal = PersistenceRemoval(vault: FileQuarantine(vault: root.appending(path: "vault")), roots: [(daemons.path, "launch_daemon")],
                                         launchctl: { calls.add($0); return 0 })
        let out = try removal.remove(plistPath: path, sha256: sha(data), commandID: "c1")
        #expect(out.contains("com.evil.persist") && out.contains("system"))
        #expect(calls.args == [["bootout", "system/com.evil.persist"]])
        #expect(!FileManager.default.fileExists(atPath: path))  // moved into the vault
        #expect(try FileManager.default.contentsOfDirectory(atPath: root.appending(path: "vault").path).count == 2)  // file + metadata
    }

    @Test func refusesWrongHashOtherFoldersAndProtectedLabels() throws {
        let root = try tmp()
        let agents = root.appending(path: "LaunchAgents")
        try FileManager.default.createDirectory(at: agents, withIntermediateDirectories: true)
        let removal = PersistenceRemoval(vault: FileQuarantine(vault: root.appending(path: "vault")), roots: [(agents.path, "launch_agent")],
                                         launchctl: { _ in 0 })
        func code(_ body: () throws -> String) -> String {
            do { _ = try body(); return "ok" } catch let f as ResponseFailure { return f.rawValue } catch { return "other" }
        }
        let data = try plist("com.evil.x")
        let p = agents.appending(path: "x.plist").path
        try data.write(to: URL(fileURLWithPath: p))
        #expect(code { try removal.remove(plistPath: p, sha256: String(repeating: "0", count: 64), commandID: "c") } == "hash_mismatch")
        let elsewhere = root.appending(path: "x.plist").path
        try data.write(to: URL(fileURLWithPath: elsewhere))
        #expect(code { try removal.remove(plistPath: elsewhere, sha256: sha(data), commandID: "c") } == "protected_path")
        for label in ["com.apple.something", "uk.co.avltree9798.hachiman.daemon"] {
            let d = try plist(label)
            let lp = agents.appending(path: "\(label).plist").path
            try d.write(to: URL(fileURLWithPath: lp))
            #expect(code { try removal.remove(plistPath: lp, sha256: sha(d), commandID: "c") } == "protected_path")
            #expect(FileManager.default.fileExists(atPath: lp))
        }
    }

    @Test func killsAWholeTree() throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", "sleep 60 & sleep 60 & wait"]
        try p.run()
        Thread.sleep(forTimeInterval: 0.5)
        let nodes = ProcessTree.snapshot()
        let root = try #require(nodes.first { $0.pid == p.processIdentifier })
        let kids = ProcessTree.descendants(of: root, in: nodes)
        #expect(kids.count == 2)
        let r = try ProcessTree.kill(pid: root.pid, startMicros: root.start, responder: ProcessResponder(protectedPathPrefixes: []))
        #expect(r.killed == 3)
        p.waitUntilExit()
        Thread.sleep(forTimeInterval: 0.2)
        let after = Set(ProcessTree.snapshot().map(\.pid))
        #expect(kids.allSatisfy { !after.contains($0.pid) })
        #expect(throws: ResponseFailure.self) { try ProcessTree.kill(pid: root.pid, startMicros: root.start) }
    }

    @Test func descendantsIgnoreReusedPIDs() {
        let nodes = [ProcessTree.Node(pid: 10, ppid: 1, start: 100), ProcessTree.Node(pid: 11, ppid: 10, start: 200),
                     ProcessTree.Node(pid: 12, ppid: 10, start: 50)]  // started before its "parent": a reused parent PID
        #expect(ProcessTree.descendants(of: nodes[0], in: nodes).map(\.pid) == [11])
    }

    @Test func forensicDownloadsAreBoundedAndHashed() throws {
        let users = try tmp()
        let dl = users.appending(path: "alice/Downloads")
        try FileManager.default.createDirectory(at: dl, withIntermediateDirectories: true)
        try Data("payload".utf8).write(to: dl.appending(path: "installer.pkg"))
        let out = Forensics.collect(usersRoot: users.path)
        let alice = try #require(out["users"]?.arrayValue?.first)
        #expect(alice["user"] == "alice")
        let item = try #require(alice["downloads"]?["items"]?.arrayValue?.first)
        #expect(item["name"] == "installer.pkg" && item["sha256"]?.stringValue == sha(Data("payload".utf8)))
        #expect(alice["quarantine_events"]?["status"] == "missing")
        #expect(out.canonicalData().count <= 200 * 1024)
    }

    @Test func commandValidation() throws {
        let s = String(repeating: "a", count: 64)
        for ok in ["/Library/LaunchDaemons/x.plist", "/Library/LaunchAgents/x.plist", "/Users/bob/Library/LaunchAgents/x.plist"] {
            #expect(try ActionValidation.parse("remove_persistence", ["path": .string(ok), "sha256": .string(s)]) == .removePersistence(path: ok, sha256: s))
        }
        for bad in ["/etc/x.plist", "/Library/LaunchDaemons/../x.plist", "/Users/bob/Library/LaunchAgents/sub/x.plist",
                    "/System/Library/LaunchDaemons/x.plist", "/Library/LaunchDaemons/x.sh"] {
            #expect(throws: CommandRejection.invalidParams) { try ActionValidation.parse("remove_persistence", ["path": .string(bad), "sha256": .string(s)]) }
        }
        #expect(try ActionValidation.parse("kill_process_tree", ["pid": 42, "start_time": 1]) == .killProcessTree(pid: 42, startTimeMicros: 1))
        #expect(throws: CommandRejection.invalidParams) { try ActionValidation.parse("kill_process_tree", ["pid": 1, "start_time": 1]) }
        #expect(try ActionValidation.parse("collect_forensics", [:]) == .collectForensics)
    }
}
