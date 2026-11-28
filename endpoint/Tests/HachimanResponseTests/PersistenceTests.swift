import Foundation
import Testing
@testable import HachimanResponse

private func tmp() -> URL {
    let u = URL(fileURLWithPath: NSTemporaryDirectory()).appending(path: "hm-pers-\(UUID().uuidString)").resolvingSymlinksInPath()
    try! FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
    return URL(fileURLWithPath: u.path(percentEncoded: false)).resolvingSymlinksInPath()
}

private func plist(_ dir: URL, _ label: String, program: [String]) throws {
    let d: [String: Any] = ["Label": label, "ProgramArguments": program, "RunAtLoad": true]
    try PropertyListSerialization.data(fromPropertyList: d, format: .xml, options: 0).write(to: dir.appending(path: "\(label).plist"))
}

@Suite("Persistence inventory")
struct PersistenceInventoryTests {
    @Test func classifiesLaunchItemsBySignature() throws {
        let dir = tmp()
        let unsigned = dir.appending(path: "payload")
        try Data("#!/bin/sh\necho hi\n".utf8).write(to: unsigned)
        chmod(unsigned.path, 0o755)
        try plist(dir, "com.example.apple", program: ["/bin/ls", "-l"])
        try plist(dir, "com.example.unsigned", program: [unsigned.path])
        try plist(dir, "com.example.missing", program: ["/nonexistent/\(UUID().uuidString)"])
        let items = PersistenceInventory.collect(roots: [(dir.path, "launch_agent")])
        let by = Dictionary(uniqueKeysWithValues: items.map { ($0.label ?? "", $0) })
        #expect(by["com.example.apple"]?.signatureStatus == "apple")
        #expect(by["com.example.unsigned"]?.signatureStatus == "unsigned")
        #expect(by["com.example.unsigned"]?.executablePath == unsigned.path)
        #expect(by["com.example.unsigned"]?.executableSHA256?.count == 64)  // hashed, so it can be contained by hash
        #expect(by["com.example.missing"]?.executableSHA256 == nil)
        #expect(by["com.example.missing"]?.signatureStatus == "missing")
        #expect(items.allSatisfy { $0.type == "launch_agent" && $0.plistSHA256.count == 64 })
    }

    @Test func ignoresSymlinksJunkAndOversizedFiles() throws {
        let dir = tmp()
        try Data("not a plist".utf8).write(to: dir.appending(path: "junk.plist"))
        try Data(repeating: 0x41, count: 600_000).write(to: dir.appending(path: "huge.plist"))
        try FileManager.default.createSymbolicLink(atPath: dir.appending(path: "link.plist").path, withDestinationPath: "/etc/hosts")
        try plist(dir, "com.example.ok", program: ["/bin/ls"])
        let items = PersistenceInventory.collect(roots: [(dir.path, "launch_daemon")])
        #expect(items.map(\.label) == ["com.example.ok"])
    }

    @Test func roundTripsThroughJSON() throws {
        let dir = tmp()
        try plist(dir, "com.example.ok", program: ["/bin/ls"])
        let items = PersistenceInventory.collect(roots: [(dir.path, "launch_agent")])
        #expect(try PersistenceInventory.decode(PersistenceInventory.encode(items)) == items)
    }
}
