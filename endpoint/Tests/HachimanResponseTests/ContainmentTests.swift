import CryptoKit
import Foundation
import Testing
@testable import HachimanResponse

@Suite("Contain an executable by hash", .serialized)
struct ContainmentTests {
    /// An ad-hoc signed copy of /bin/sleep: runs on arm64, but isn't an Apple platform binary.
    func adhocSleeper(in dir: URL) throws -> (URL, String) {
        let exe = dir.appending(path: "payload")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: exe)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        p.arguments = ["--force", "-s", "-", exe.path]
        try p.run(); p.waitUntilExit()
        let sha = SHA256.hash(data: try Data(contentsOf: exe)).map { String(format: "%02x", $0) }.joined()
        return (exe, sha)
    }

    @Test func killsEveryProcessRunningTheBinaryAndQuarantinesIt() throws {
        let dir = tempDir(), vault = tempDir()
        let (exe, sha) = try adhocSleeper(in: dir)
        let procs = try (0..<2).map { _ -> Process in
            let p = Process(); p.executableURL = exe; p.arguments = ["30"]; try p.run(); return p
        }
        defer { procs.forEach { if $0.isRunning { $0.terminate() } } }
        let out = Containment(vault: FileQuarantine(vault: vault)).contain(sha256: sha, quarantine: true, commandID: "c1")
        procs.forEach { $0.waitUntilExit() }
        #expect(procs.allSatisfy { $0.terminationStatus == SIGKILL })
        #expect(Set(out.killed) == Set(procs.map(\.processIdentifier)))
        // The kernel reports the real path (/private/var/...), the temp URL may use the /var symlink.
        let bare = { (p: String) in p.hasPrefix("/private/") ? String(p.dropFirst("/private".count)) : p }
        #expect(out.quarantined.map(bare) == [bare(exe.path)], "failed: \(out.failed)")
        #expect(!FileManager.default.fileExists(atPath: exe.path))
    }

    @Test func neverTouchesApplePlatformBinaries() throws {
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/sleep"); p.arguments = ["30"]; try p.run()
        defer { p.terminate() }
        let sha = SHA256.hash(data: try Data(contentsOf: URL(fileURLWithPath: "/bin/sleep"))).map { String(format: "%02x", $0) }.joined()
        let out = Containment(vault: FileQuarantine(vault: tempDir())).contain(sha256: sha, quarantine: true, commandID: "c2")
        #expect(out.killed.isEmpty && out.quarantined.isEmpty && p.isRunning)
        #expect(out.skippedPlatform >= 1)
    }

    @Test func unknownHashDoesNothing() {
        let out = Containment(vault: FileQuarantine(vault: tempDir())).contain(sha256: String(repeating: "0", count: 64), quarantine: true, commandID: "c3")
        #expect(out.killed.isEmpty && out.quarantined.isEmpty)
        #expect(out.json["killed"]?.arrayValue?.isEmpty == true)
    }
}
