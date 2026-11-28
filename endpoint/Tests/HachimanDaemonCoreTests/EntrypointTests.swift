import Foundation
import Testing

/// Regression guards for the executables' top-level code, which unit tests
/// can't exercise in-process. Both bugs shipped once and crashed with SIGTRAP.
@Suite("Executable entrypoints")
struct EntrypointTests {
    static let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appending(path: "Sources")

    /// The file's code with `//` comment lines removed.
    static func source(_ target: String) throws -> String {
        try String(contentsOf: sources.appending(path: "\(target)/main.swift"), encoding: .utf8)
            .split(separator: "\n", omittingEmptySubsequences: false)
            .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }
            .joined(separator: "\n")
    }

    static func hasTopLevelAwait(_ s: String) -> Bool {
        s.split(separator: "\n").contains { $0.hasPrefix("await ") || $0.contains("= await ") && !$0.hasPrefix(" ") && !$0.hasPrefix("\t") }
    }

    @Test(arguments: ["HachimanDaemon", "HachimanCLI", "HachimanResponder"])
    func asyncMainNeverCallsDispatchMain(target: String) throws {
        let s = try Self.source(target)
        if Self.hasTopLevelAwait(s) {
            #expect(!s.contains("dispatchMain()"), "\(target): dispatchMain() inside an async main aborts the process")
        }
    }

    @Test func cliXPCCallbacksAreNotFormedInTopLevelCode() throws {
        // Closures handed to NSXPCConnection run on XPC's queue. Formed in top-level
        // (main-actor) code they inherit main-actor isolation and Swift 6 traps.
        let s = try Self.source("HachimanCLI")
        let topLevel = s.split(separator: "\n").filter { !$0.hasPrefix(" ") && !$0.hasPrefix("\t") && !$0.hasPrefix("}") }
        #expect(!topLevel.contains { $0.contains("remoteObjectProxyWithErrorHandler") || $0.contains(".request(") })
        #expect(s.contains("nonisolated func exchange"))
    }
}
