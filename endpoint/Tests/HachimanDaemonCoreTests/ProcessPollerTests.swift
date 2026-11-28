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
