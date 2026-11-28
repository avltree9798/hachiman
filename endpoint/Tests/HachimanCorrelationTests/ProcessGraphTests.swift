import Testing
import HachimanDomain
@testable import HachimanCorrelation

func key(_ pid: Int32, _ ver: Int32, boot: String = "b1") -> ProcessKey { ProcessKey(bootID: boot, pid: pid, pidVersion: ver) }

func info(_ path: String, signing: String? = nil, team: String? = nil, platform: Bool = false) -> ExecutableInfo {
    ExecutableInfo(path: path, signingID: signing, teamID: team, isPlatformBinary: platform, cdhash: nil, sha256: nil)
}

@Suite("Process graph (REQ-EPT-009)")
struct ProcessGraphTests {
    @Test func ancestryFollowsVerifiedParentsNearestFirst() {
        var g = ProcessGraph(capacity: 100)
        g.observeExec(key(1, 1), parent: nil, exec: info("/sbin/launchd", platform: true), atMicros: 0, rootOfTrust: true)
        g.observeExec(key(500, 1), parent: key(1, 1), exec: info("/bin/zsh", platform: true), atMicros: 1)
        g.observeExec(key(600, 2), parent: key(500, 1), exec: info("/usr/local/bin/node"), atMicros: 2)
        let a = g.ancestry(of: key(600, 2), maxDepth: 8)
        #expect(a.chain.map { $0["executable_basename"]?.stringValue } == ["zsh", "launchd"])
        #expect(a.complete)
    }

    @Test func pidReuseIsDisambiguatedByPidVersion() {
        var g = ProcessGraph(capacity: 100)
        g.observeExec(key(1, 1), parent: nil, exec: info("/sbin/launchd", platform: true), atMicros: 0, rootOfTrust: true)
        g.observeExec(key(700, 1), parent: key(1, 1), exec: info("/usr/bin/curl", platform: true), atMicros: 1)
        g.observeExit(key(700, 1), atMicros: 2)
        g.observeExec(key(700, 2), parent: key(1, 1), exec: info("/tmp/evil"), atMicros: 3)  // same PID, new instance
        g.observeExec(key(800, 1), parent: key(700, 1), exec: info("/bin/sh", platform: true), atMicros: 4)
        let a = g.ancestry(of: key(800, 1), maxDepth: 4)
        #expect(a.chain.first?["executable_path"]?.stringValue == "/usr/bin/curl")  // not /tmp/evil
    }

    @Test func missingParentIsIncompleteNeverFabricated() {
        var g = ProcessGraph(capacity: 100)
        g.observeExec(key(900, 1), parent: key(42, 7), exec: info("/bin/sh"), atMicros: 0)  // parent pre-dates sensor
        let a = g.ancestry(of: key(900, 1), maxDepth: 4)
        #expect(a.chain.isEmpty && !a.complete)
        #expect(g.ancestry(of: key(1, 1, boot: "other"), maxDepth: 2).complete == false)
    }

    @Test func boundedCapacityEvictsExitedFirstAndMarksAmbiguity() {
        var g = ProcessGraph(capacity: 3)
        g.observeExec(key(1, 1), parent: nil, exec: info("/sbin/launchd", platform: true), atMicros: 0, rootOfTrust: true)
        g.observeExec(key(2, 1), parent: key(1, 1), exec: info("/a"), atMicros: 1)
        g.observeExit(key(2, 1), atMicros: 2)
        g.observeExec(key(3, 1), parent: key(1, 1), exec: info("/b"), atMicros: 3)
        g.observeExec(key(4, 1), parent: key(2, 1), exec: info("/c"), atMicros: 4)
        #expect(g.count <= 3)
        #expect(g.stats.evicted >= 1)
        #expect(g.ancestry(of: key(4, 1), maxDepth: 3).complete == false)  // evicted parent → incomplete
    }

    @Test func depthLimitIsRespected() {
        var g = ProcessGraph(capacity: 100)
        g.observeExec(key(1, 1), parent: nil, exec: info("/sbin/launchd", platform: true), atMicros: 0, rootOfTrust: true)
        for i in 2...40 { g.observeExec(key(Int32(i), 1), parent: key(Int32(i - 1), 1), exec: info("/p\(i)"), atMicros: Int64(i)) }
        let a = g.ancestry(of: key(40, 1), maxDepth: 32)
        #expect(a.chain.count == 32 && !a.complete)  // truncated by bound, not claimed complete
    }

    @Test func cycleInMalformedInputTerminates() {
        var g = ProcessGraph(capacity: 10)
        g.observeExec(key(2, 1), parent: key(3, 1), exec: info("/x"), atMicros: 0)
        g.observeExec(key(3, 1), parent: key(2, 1), exec: info("/y"), atMicros: 0)
        let a = g.ancestry(of: key(2, 1), maxDepth: 32)
        #expect(!a.complete && a.chain.count <= 2)
    }
}

@Suite("Tool family and AI attribution (REQ-EPT-025/026)")
struct AttributionTests {
    @Test func toolFamilyRequiresInterpreterAndScriptIdentity() {
        let m = ToolFamilyMapper()
        #expect(m.family(executablePath: "/opt/homebrew/bin/node", scriptPath: "/opt/homebrew/lib/node_modules/npm/bin/npm-cli.js") == .npm)
        #expect(m.family(executablePath: "/usr/bin/python3", scriptPath: "/Users/d/.venv/bin/pip") == .pip)
        #expect(m.family(executablePath: "/bin/bash", scriptPath: "/opt/homebrew/Library/Homebrew/brew.sh") == .brew)
        #expect(m.family(executablePath: "/tmp/npm", scriptPath: nil) == nil)  // name alone is not identity
        #expect(m.family(executablePath: "/usr/local/bin/evil", scriptPath: "/x/npm-cli.js") == nil)
    }

    @Test func agentAttributionNeedsVerifiedSigningIdentityInAncestry() {
        let agents = AgentIdentities([AgentIdentity(name: "example-agent", signingID: "com.example.agent", teamID: "ABCDE12345")])
        let verified: [[String: JSONValue]] = [["signing_id": "com.example.agent", "team_id": "ABCDE12345", "executable_basename": "agent"]]
        let a = agents.attribute(Ancestry(chain: verified.map { .object($0) }, complete: true))
        #expect(a?.agent == "example-agent" && a?.confidence == .high)
        // Same basename, wrong or missing team: not attributed.
        let spoof: [[String: JSONValue]] = [["signing_id": "com.example.agent", "team_id": "ZZZZZ99999", "executable_basename": "agent"]]
        #expect(agents.attribute(Ancestry(chain: spoof.map { .object($0) }, complete: true)) == nil)
        let nameOnly: [[String: JSONValue]] = [["executable_basename": "agent"]]
        #expect(agents.attribute(Ancestry(chain: nameOnly.map { .object($0) }, complete: true)) == nil)
    }
}
