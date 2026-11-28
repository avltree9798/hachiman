import CryptoKit
import Foundation
import Testing
import HachimanDomain
@testable import HachimanResponse

@Suite("File scan", .serialized)
struct FileScanTests {
    func sha(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }

    @Test func hashesDropLocationsAndAppsAndCachesUnchangedFiles() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: "hm-scan-\(UUID().uuidString)")
        let dl = root.appending(path: "users/alice/Downloads")
        let app = root.appending(path: "users/alice/Applications/Tool.app/Contents/MacOS")
        let shared = root.appending(path: "shared/deep/er")
        for d in [dl, app, shared] { try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true) }
        try Data("payload".utf8).write(to: dl.appending(path: "invoice.pkg"))
        try Data("tool".utf8).write(to: app.appending(path: "Tool"))
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleExecutable": "Tool"], format: .xml, options: 0)
            .write(to: root.appending(path: "users/alice/Applications/Tool.app/Contents/Info.plist"))
        try Data("x".utf8).write(to: shared.appending(path: "dropper"))
        try FileManager.default.createSymbolicLink(atPath: dl.appending(path: "link").path, withDestinationPath: "/etc/hosts")
        let scan = FileScan(usersRoot: root.appending(path: "users").path, extraRoots: [root.appending(path: "shared").path])
        let out = scan.scan(persistencePrograms: [])
        let files = Dictionary(uniqueKeysWithValues: (out["files"]?.arrayValue ?? []).map { ($0["path"]!.stringValue!, $0["sha256"]!.stringValue!) })
        #expect(files[dl.appending(path: "invoice.pkg").path] == sha(Data("payload".utf8)))
        #expect(files[app.appending(path: "Tool").path] == sha(Data("tool".utf8)))
        #expect(files[shared.appending(path: "dropper").path] == sha(Data("x".utf8)))
        #expect(files.keys.allSatisfy { !$0.hasSuffix("/link") })  // symlinks are never followed
        #expect(out["incomplete"] == false)
        // Unchanged files come from the cache; a changed file is hashed again.
        try Data("payload2".utf8).write(to: dl.appending(path: "invoice.pkg"))
        let again = scan.scan(persistencePrograms: [])
        let f2 = Dictionary(uniqueKeysWithValues: (again["files"]?.arrayValue ?? []).map { ($0["path"]!.stringValue!, $0["sha256"]!.stringValue!) })
        #expect(f2[dl.appending(path: "invoice.pkg").path] == sha(Data("payload2".utf8)))
    }
}
