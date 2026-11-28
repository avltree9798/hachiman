import CryptoKit
import Foundation
import Testing
@testable import HachimanResponse

@Suite("Agent self-integrity")
struct SelfIntegrityTests {
    func sha(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }

    @Test func intactFilesPass() throws {
        let dir = tempDir()
        let rules = dir.appending(path: "rules.json")
        try Data("{\"rules\":[]}".utf8).write(to: rules)
        let failures = SelfIntegrity.check(binaries: [("/bin/ls", "anchor apple")], rulesPath: rules.path, expectedRulesSHA256: sha(Data("{\"rules\":[]}".utf8)))
        #expect(failures.isEmpty, "\(failures)")
    }

    @Test func detectsModifiedRulesAndBadOrMissingBinaries() throws {
        let dir = tempDir()
        let rules = dir.appending(path: "rules.json")
        try Data("{\"rules\":[\"tampered\"]}".utf8).write(to: rules)
        let unsigned = dir.appending(path: "tool")
        try Data("#!/bin/sh\n".utf8).write(to: unsigned)
        let failures = SelfIntegrity.check(
            binaries: [(unsigned.path, "anchor apple"), (dir.appending(path: "missing").path, "anchor apple"), ("/bin/ls", "anchor apple generic and certificate leaf[subject.OU] = \"ZZZZZZZZZZ\"")],
            rulesPath: rules.path, expectedRulesSHA256: String(repeating: "0", count: 64))
        #expect(Set(failures) == ["rules_modified", "signature_invalid:tool", "binary_missing:missing", "signature_invalid:ls"])
    }

    @Test func noExpectedHashMeansRulesAreNotJudged() throws {
        let dir = tempDir()
        let rules = dir.appending(path: "rules.json")
        try Data("x".utf8).write(to: rules)
        #expect(SelfIntegrity.check(binaries: [], rulesPath: rules.path, expectedRulesSHA256: nil).isEmpty)
    }
}
