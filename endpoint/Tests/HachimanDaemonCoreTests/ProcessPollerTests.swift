import Foundation
import Testing
import HachimanCorrelation
import HachimanDomain
import HachimanRules
import HachimanStore
@testable import HachimanDaemonCore

@Suite("Process polling and behaviour rules")
struct ProcessPollerTests {
    func pipeline() throws -> (DetectionPipeline, LocalStore) {
        let store = try LocalStore.inMemory()
        let bundle = try RuleBundle.decode(Data(contentsOf: repo.appending(path: "rules/dist/endpoint-rules.json")))
        let p = DetectionPipeline(store: store, rules: bundle.rules, deviceID: "dev-1", iocs: .empty, capabilities: SensorCapabilities.macOSBaseline,
                                  agents: AgentIdentities([]), selfProcesses: [], platform: .macos)
        return (p, store)
    }

    func proc(_ pid: Int64, start: Int64, path: String, args: [String], ppid: Int64 = 1, ppidStart: Int64 = 1, platform: Bool = true) -> JSONValue {
        ["pid": .int(pid), "ppid": .int(ppid), "ppid_start_time": .int(ppidStart), "uid": 501, "start_time": .int(start),
         "executable_path": .string(path), "is_platform_binary": .bool(platform), "signing_flags": 0x1, "signing_id": "com.apple.x",
         "args": .array(args.map { .string($0) })]
    }

    @Test func convertsSnapshotsIntoExecEventsWithStableParentLinks() {
        let snap: JSONValue = ["processes": .array([proc(700, start: 1_795_773_000_123_456, path: "/usr/bin/osascript", args: ["osascript", "-e", "x"],
                                                         ppid: 650, ppidStart: 1_795_772_000_000_000)])]
        let e = ProcessEvents.events(from: snap)[0]
        #expect(e["kind"] == "process.exec" && e["process"]?["executable_basename"] == "osascript")
        #expect(e["process"]?["args_text"] == "osascript -e x")
        #expect(e["actor"]?["pid_version"] == .int(ProcessEvents.pidVersion(1_795_772_000_000_000)))
    }

    @Test func fakePasswordPromptAlertsAndArgumentsAreNeverStored() async throws {
        let (p, store) = try pipeline()
        let prompt = ProcessEvents.events(from: ["processes": .array([
            proc(701, start: now - 5_000_000, path: "/usr/bin/osascript",
                 args: ["osascript", "-e", "display dialog \"Enter your password\" default answer \"\" with hidden answer"]),
        ])])
        try await p.ingestLocal(prompt, source: "poll", nowMicros: now)
        let (alerts, _) = try store.listAlerts(status: nil, limit: 10, cursor: nil)
        #expect(alerts.map(\.ruleID) == ["CRED-003"])
        #expect(try store.eventCount() == 1)
        let digest = await p.lastEventIDForTesting()
        let id = "poll-" + (try #require(digest))
        let stored = try #require(try store.eventPayload(id: id))
        #expect(stored["process"]?["args_text"] == nil)
        #expect(!stored.canonicalString.contains("password"))
    }

    @Test func routineProcessesLeaveNoTrace() async throws {
        let (p, store) = try pipeline()
        let routine = ProcessEvents.events(from: ["processes": .array([
            proc(800, start: now - 1_000_000, path: "/bin/ls", args: ["ls", "-la"]),
            proc(801, start: now - 900_000, path: "/usr/bin/security", args: ["security", "find-certificate", "-a"]),
        ])])
        try await p.ingestLocal(routine, source: "poll", nowMicros: now)
        #expect(try store.alertCount() == 0)
        #expect(try store.eventCount() == 0)
    }

    @Test func keychainDumpAndGatekeeperOff() async throws {
        let (p, store) = try pipeline()
        let evs = ProcessEvents.events(from: ["processes": .array([
            proc(900, start: now - 3_000_000, path: "/usr/bin/security", args: ["security", "dump-keychain", "-d"]),
            proc(901, start: now - 2_000_000, path: "/usr/sbin/spctl", args: ["spctl", "--master-disable"]),
        ])])
        try await p.ingestLocal(evs, source: "poll", nowMicros: now)
        let (alerts, _) = try store.listAlerts(status: nil, limit: 10, cursor: nil)
        #expect(Set(alerts.map(\.ruleID)) == ["CRED-001", "DEF-002"])
    }
}

@Suite("File reputation")
struct FileReputationTests {
    @Test func knownMalwareFileAndProcessAlertOnceTheListIsLoaded() async throws {
        let store = try LocalStore.inMemory()
        let bundle = try RuleBundle.decode(Data(contentsOf: repo.appending(path: "rules/dist/endpoint-rules.json")))
        let p = DetectionPipeline(store: store, rules: bundle.rules, deviceID: "dev-1", iocs: .empty, capabilities: SensorCapabilities.macOSBaseline,
                                  agents: AgentIdentities([]), selfProcesses: [], platform: .macos)
        let bad = String(repeating: "5e", count: 32)
        let scan: JSONValue = ["files": .array([["path": "/Users/a/Downloads/x.dmg", "sha256": .string(bad)],
                                                ["path": "/Users/a/Downloads/ok.dmg", "sha256": .string(String(repeating: "6f", count: 32))]])]
        try await p.ingestLocal(FileScanEvents.events(from: scan, nowMicros: now), source: "scan", nowMicros: now)
        #expect(try store.alertCount() == 0)  // no list yet: nothing can match
        await p.updateIOCs(MalwareHashes.lookup([bad]))
        try await p.ingestLocal(FileScanEvents.events(from: scan, nowMicros: now + 1), source: "scan", nowMicros: now + 1)
        let (alerts, _) = try store.listAlerts(status: nil, limit: 10, cursor: nil)
        #expect(alerts.map(\.ruleID) == ["FILE-001"])
        #expect(try store.eventCount() == 1)  // the clean file left no trace
        // The same hash running (unsigned, from Downloads) trips EXEC-003, and EXEC-011 for the location.
        let proc: JSONValue = ["processes": .array([["pid": 990, "ppid": 1, "ppid_start_time": 1, "uid": 501, "start_time": .int(now - 10),
                                                     "executable_path": "/Users/a/Downloads/x", "is_platform_binary": false, "signing_flags": 0,
                                                     "sha256": .string(bad), "args": .array(["x"])]])]
        try await p.ingestLocal(ProcessEvents.events(from: proc), source: "poll", nowMicros: now + 2)
        let ids = Set(try store.listAlerts(status: nil, limit: 10, cursor: nil).0.map(\.ruleID))
        #expect(ids == ["FILE-001", "EXEC-003", "EXEC-011"], "got \(ids)")
    }
}

@Suite("Polling alongside the ES sensor")
struct PollerSensorCoverageTests {
    static let snapshot: JSONValue = ["processes": .array([
        ["pid": 701, "ppid": 1, "ppid_start_time": 1, "uid": 501, "start_time": .int(now - 5_000_000), "executable_path": "/usr/bin/osascript",
         "is_platform_binary": true, "signing_flags": 1, "signing_id": "com.apple.osascript",
         "args": .array(["osascript", "-e", "display dialog \"Enter your password\" default answer \"\" with hidden answer"])],
        ["pid": 990, "ppid": 1, "ppid_start_time": 1, "uid": 501, "start_time": .int(now - 10), "executable_path": "/Users/a/Downloads/x",
         "is_platform_binary": false, "signing_flags": 0, "args": .array(["x"])],
    ])]

    func run(covered: Bool) async throws -> (Set<String>, ProcessPoller) {
        let store = try LocalStore.inMemory()
        let bundle = try RuleBundle.decode(Data(contentsOf: repo.appending(path: "rules/dist/endpoint-rules.json")))
        let p = DetectionPipeline(store: store, rules: bundle.rules, deviceID: "dev-1", iocs: .empty, capabilities: SensorCapabilities.macOSBaseline,
                                  agents: AgentIdentities([]), selfProcesses: [], platform: .macos)
        let poller = ProcessPoller(pipeline: p, fetch: { Self.snapshot }, sensorCoversProcesses: { covered })
        await poller.poll(nowMicros: now)
        return (Set(try store.listAlerts(status: nil, limit: 10, cursor: nil).0.map(\.ruleID)), poller)
    }

    @Test func withoutTheSensorEveryProcessRuleRuns() async throws {
        let (ids, poller) = try await run(covered: false)
        #expect(ids.contains("CRED-003") && ids.contains("EXEC-011"), "got \(ids)")
        let (full, args) = (await poller.fullPolls, await poller.argumentOnlyPolls)
        #expect(full == 1 && args == 0)
    }

    @Test func whileTheSensorIsProtectedOnlyCommandLineRulesRun() async throws {
        let (ids, poller) = try await run(covered: true)
        #expect(ids == ["CRED-003"], "got \(ids)")  // EXEC-011 is left to the sensor's own exec event
        let (full, args) = (await poller.fullPolls, await poller.argumentOnlyPolls)
        #expect(args == 1 && full == 0)
    }
}

@Suite("Credential-store opens")
struct CredentialOpenTests {
    @Test func onlySuspiciousOpensAreKept() async throws {
        let store = try LocalStore.inMemory()
        let bundle = try RuleBundle.decode(Data(contentsOf: repo.appending(path: "rules/dist/endpoint-rules.json")))
        let p = DetectionPipeline(store: store, rules: bundle.rules, deviceID: "dev-1", iocs: .empty, capabilities: SensorCapabilities.macOSBaseline,
                                  agents: AgentIdentities([]), selfProcesses: [], platform: .macos)
        let login = "/Users/a/Library/Application Support/Google/Chrome/Default/Login Data"
        func open(_ pid: Int64, _ proc: [String: JSONValue]) -> JSONValue {
            var pr = proc
            pr["pid"] = .int(pid); pr["pid_version"] = 1; pr["uid"] = 501
            return ["kind": "file.open", "occurred_at": .string(UTCTimestamp.format(micros: now)), "process": .object(pr),
                    "target": ["path": .string(login), "action": "open"]]
        }
        let chrome = open(10, ["executable_path": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "is_platform_binary": false,
                               "team_id": "EQHXZ8M8AV", "signing_flags": 0x1])
        let stealer = open(11, ["executable_path": "/Users/a/Downloads/update", "is_platform_binary": false, "signing_flags": 0])
        try await p.ingestLocal([chrome, stealer], source: "test", nowMicros: now)
        let (alerts, _) = try store.listAlerts(status: nil, limit: 10, cursor: nil)
        #expect(alerts.map(\.ruleID) == ["CRED-010"])
        #expect(try store.eventCount() == 1)  // Chrome reading its own passwords leaves no trace
    }
}
