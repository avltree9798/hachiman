import Foundation
import Testing
import HachimanCrypto
@testable import HachimanActions
@testable import HachimanResponse

@Suite("Agent self-update", .serialized)
struct AgentUpdateTests {
    let team = "W6RB25ZNB7"
    let rules = Data(#"{"rules":[]}"#.utf8)

    /// A temp release: the four files, packed the way scripts/release-macos-agent.sh packs them.
    func release(version: String = "1.1.0", extra: [String] = [], symlinkRules: Bool = false) throws -> (dir: URL, archive: Data) {
        let dir = FileManager.default.temporaryDirectory.appending(path: "hm-update-\(UUID().uuidString)")
        let src = dir.appending(path: "src")
        try FileManager.default.createDirectory(at: src, withIntermediateDirectories: true)
        for f in ["hachimand", "hachimanctl", "hachiman-responder"] { try Data("bin:\(f):\(version)".utf8).write(to: src.appending(path: f)) }
        if symlinkRules { try FileManager.default.createSymbolicLink(atPath: src.appending(path: "endpoint-rules.json").path, withDestinationPath: "/etc/hosts") }
        else { try rules.write(to: src.appending(path: "endpoint-rules.json")) }
        for e in extra { try Data("x".utf8).write(to: src.appending(path: e)) }
        let archive = dir.appending(path: "a.tar.gz")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        p.arguments = ["-czf", archive.path, "-C", src.path, "hachimand", "hachimanctl", "hachiman-responder", "endpoint-rules.json"] + extra
        try p.run(); p.waitUntilExit()
        for sub in ["bin", "rules", "stage", "ctl"] { try FileManager.default.createDirectory(at: dir.appending(path: sub), withIntermediateDirectories: true) }
        try Data("old daemon".utf8).write(to: dir.appending(path: "bin/hachimand"))
        return (dir, try Data(contentsOf: archive))
    }

    func layout(_ dir: URL) -> AgentUpdater.Layout {
        var l = AgentUpdater.Layout(stagingDirectory: dir.appending(path: "stage").path)
        l.binDirectory = dir.appending(path: "bin").path
        l.ctlPath = dir.appending(path: "ctl/hachimanctl").path
        l.rulesPath = dir.appending(path: "rules/endpoint-rules.json").path
        return l
    }

    func updater(_ dir: URL, archive: Data, current: String = "1.0.0", plistVersion: String = "1.1.0", rulesSHA: String? = nil,
                 signed: Bool = true) -> AgentUpdater {
        let sha = rulesSHA ?? Digests.sha256Hex(rules)
        return AgentUpdater(teamID: team, currentVersion: current, layout: layout(dir), download: { _, _ in archive },
                            signature: { _, req in
                                guard signed, req.contains("certificate leaf[subject.OU] = \"W6RB25ZNB7\"") else { return nil }
                                return ["CFBundleShortVersionString": plistVersion, "HachimanTeamID": "W6RB25ZNB7", "HachimanRulesSHA256": sha]
                            }, setOwner: false)
    }

    func run(_ u: AgentUpdater, _ archive: Data, version: String = "1.1.0", sha: String? = nil) throws -> String {
        try u.run(version: version, url: "https://github.com/o/r/releases/download/agent-v\(version)/hachiman-agent-\(version).tar.gz",
                  sha256: sha ?? Digests.sha256Hex(archive), size: archive.count)
    }

    @Test func installsAVerifiedNewerReleaseAndKeepsTheOldOne() throws {
        let (dir, archive) = try release()
        let out = try run(updater(dir, archive: archive), archive)
        #expect(out.contains("1.0.0 -> 1.1.0"))
        #expect(try String(contentsOf: dir.appending(path: "bin/hachimand"), encoding: .utf8) == "bin:hachimand:1.1.0")
        #expect(try String(contentsOf: dir.appending(path: "bin/previous/hachimand"), encoding: .utf8) == "old daemon")
        #expect(try Data(contentsOf: dir.appending(path: "rules/endpoint-rules.json")) == rules)
        #expect(FileManager.default.fileExists(atPath: dir.appending(path: "ctl/hachimanctl").path))
    }

    @Test func refusesEverythingThatIsntExactlyRight() throws {
        let (dir, archive) = try release()
        func code(_ body: () throws -> String) -> String {
            do { _ = try body(); return "ok" } catch let f as ResponseFailure { return f.rawValue } catch { return "other" }
        }
        #expect(code { try run(updater(dir, archive: archive, current: "1.1.0"), archive) } == "update_not_newer")
        #expect(code { try run(updater(dir, archive: archive, current: "2.0.0"), archive) } == "update_not_newer")  // no downgrade
        #expect(code { try run(updater(dir, archive: archive), archive, sha: String(repeating: "0", count: 64)) } == "update_digest_mismatch")
        #expect(code { try run(updater(dir, archive: archive, signed: false), archive) } == "update_signature_invalid")
        #expect(code { try run(updater(dir, archive: archive, plistVersion: "1.0.9"), archive) } == "update_version_mismatch")
        #expect(code { try run(updater(dir, archive: archive, rulesSHA: String(repeating: "a", count: 64)), archive) } == "update_rules_mismatch")
        let (d2, extra) = try release(extra: ["evil.sh"])
        #expect(code { try run(updater(d2, archive: extra), extra) } == "update_bad_archive")
        let (d3, link) = try release(symlinkRules: true)
        #expect(code { try run(updater(d3, archive: link), link) } == "update_bad_archive")
        // Nothing was installed by any refused attempt.
        #expect(try String(contentsOf: dir.appending(path: "bin/hachimand"), encoding: .utf8) == "old daemon")
    }

    @Test func versionOrdering() {
        #expect(AgentUpdater.isNewer("1.0.10", than: "1.0.9"))
        #expect(AgentUpdater.isNewer("2.0.0", than: "1.99.99"))
        #expect(!AgentUpdater.isNewer("1.0.0", than: "1.0.0"))
        #expect(!AgentUpdater.isNewer("1.0", than: "0.9.0"))
    }

    @Test func commandOnlyAcceptsGitHubReleaseAssetsForThatVersion() {
        let ok = "https://github.com/avltree9798/hachiman/releases/download/agent-v1.1.0/hachiman-agent-1.1.0.tar.gz"
        #expect(ActionValidation.isAgentReleaseURL(ok, version: "1.1.0"))
        for bad in ["http://github.com/a/b/releases/download/t/hachiman-agent-1.1.0.tar.gz",
                    "https://evil.example/a/b/releases/download/t/hachiman-agent-1.1.0.tar.gz",
                    "https://github.com/a/b/releases/download/t/hachiman-agent-1.2.0.tar.gz",
                    "https://github.com/a/b/releases/download/../hachiman-agent-1.1.0.tar.gz",
                    "https://github.com:8443/a/b/releases/download/t/hachiman-agent-1.1.0.tar.gz",
                    "https://u@github.com/a/b/releases/download/t/hachiman-agent-1.1.0.tar.gz",
                    ok + "?x=1"] {
            #expect(!ActionValidation.isAgentReleaseURL(bad, version: "1.1.0"), "\(bad)")
        }
        #expect(ActionValidation.isAgentVersion("1.2.3") && !ActionValidation.isAgentVersion("1.2") && !ActionValidation.isAgentVersion("1.2.x"))
    }

    @Test func realSignatureCheckRejectsBinariesFromOtherTeams() {
        // /bin/ls is Apple-signed, but not by this team or with this identifier.
        #expect(AgentUpdater.codeSignature("/bin/ls", #"anchor apple generic and identifier "uk.co.avltree9798.hachiman.daemon" and certificate leaf[subject.OU] = "W6RB25ZNB7""#) == nil)
    }
}
