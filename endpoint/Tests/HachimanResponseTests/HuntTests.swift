import CryptoKit
import Foundation
import Testing
import HachimanDomain
@testable import HachimanResponse

@Suite("Hunting on this Mac", .serialized)
struct HuntTests {
    func matches(_ out: JSONValue) -> [JSONValue] { out["matches"]?.arrayValue ?? [] }

    @Test func findsARunningProcessByHash() throws {
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/sleep"); p.arguments = ["30"]; try p.run()
        defer { p.terminate() }
        let sha = SHA256.hash(data: try Data(contentsOf: URL(fileURLWithPath: "/bin/sleep"))).map { String(format: "%02x", $0) }.joined()
        let out = Hunt.run(.sha256(sha), persistenceRoots: [], appRoots: [])
        #expect(matches(out).contains { $0["where"] == "process" && $0["pid"]?.intValue == Int64(p.processIdentifier) })
    }

    @Test func findsAnAppByBundleID() {
        let out = Hunt.run(.bundleID("com.apple.calculator"), persistenceRoots: [], appRoots: ["/System/Applications"])
        #expect(matches(out).contains { $0["where"] == "application" && $0["path"]?.stringValue?.hasSuffix("Calculator.app") == true })
        #expect(matches(Hunt.run(.bundleID("com.example.nothing"), persistenceRoots: [], appRoots: ["/System/Applications"])).isEmpty)
    }

    @Test func findsAPathWithItsHashAndALaunchItemByLabel() throws {
        let dir = tempDir()
        let f = dir.appending(path: "x.bin")
        try Data("hello".utf8).write(to: f)
        let byPath = matches(Hunt.run(.path(f.path), persistenceRoots: [], appRoots: []))
        #expect(byPath.first?["sha256"] == .string(SHA256.hash(data: Data("hello".utf8)).map { String(format: "%02x", $0) }.joined()))
        let plist: [String: Any] = ["Label": "com.example.updater", "ProgramArguments": ["/bin/ls"]]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: dir.appending(path: "com.example.updater.plist"))
        let byLabel = matches(Hunt.run(.persistenceLabel("com.example.updater"), persistenceRoots: [(dir.path, "launch_agent")], appRoots: []))
        #expect(byLabel.first?["where"] == "persistence" && byLabel.first?["label"] == "com.example.updater")
    }

    @Test func parsesHuntQueriesStrictly() {
        #expect(HuntQuery(type: "sha256", value: String(repeating: "a", count: 64)) == .sha256(String(repeating: "a", count: 64)))
        #expect(HuntQuery(type: "sha256", value: "nope") == nil)
        #expect(HuntQuery(type: "path", value: "relative") == nil)
        #expect(HuntQuery(type: "bundle_id", value: "com.example.app") == .bundleID("com.example.app"))
        #expect(HuntQuery(type: "shell", value: "id") == nil)
    }
}
