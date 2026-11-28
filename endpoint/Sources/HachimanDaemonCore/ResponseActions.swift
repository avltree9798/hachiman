import Foundation
import HachimanActions
import HachimanDomain
import HachimanIPC
import HachimanResponse
import HachimanStore

/// Network isolation: everything blocked except the console. Implemented by the
/// network extension; the daemon only forwards verified commands to it.
/// What a root component needs to re-verify a command: the exact signed envelope
/// and the trust the daemon proposes (pinned by the component only if it has none).
public struct ActionContext: Sendable {
    public let envelope: Data
    public let trust: RootTrust
}

public protocol IsolationControlling: Sendable {
    func isolate(_ ctx: ActionContext) async throws
    func release(_ ctx: ActionContext) async throws
}

/// Process and file response. Implemented by hachiman-responder (root), which
/// verifies the signed command again itself: a compromised daemon can't drive it.
public protocol SensorResponding: Sendable {
    func kill(_ ctx: ActionContext) async throws
    func quarantine(_ ctx: ActionContext) async throws
    func collectProcesses(_ ctx: ActionContext) async throws -> JSONValue
    func contain(_ ctx: ActionContext) async throws -> JSONValue
    func hunt(_ ctx: ActionContext) async throws -> JSONValue
    func update(_ ctx: ActionContext) async throws -> JSONValue
    func cleanup(_ ctx: ActionContext) async throws -> JSONValue
}

/// Live shell: the root shell helper re-verifies the command and enforces the local opt-in.
public protocol ShellLaunching: Sendable {
    func open(_ ctx: ActionContext) async throws
}

public struct UnavailableShell: ShellLaunching {
    public init() {}
    public func open(_ ctx: ActionContext) async throws { throw ResponseError.unavailable("shell_unavailable") }
}

public enum ResponseError: Error, Sendable, Equatable {
    /// The component that would act is not installed or not running.
    case unavailable(String)
    case failed(String)
}

public struct UnavailableIsolation: IsolationControlling {
    public init() {}
    public func isolate(_ ctx: ActionContext) async throws { throw ResponseError.unavailable("isolation_unavailable") }
    public func release(_ ctx: ActionContext) async throws { throw ResponseError.unavailable("isolation_unavailable") }
}

public struct UnavailableResponder: SensorResponding {
    public init() {}
    public func kill(_ ctx: ActionContext) async throws { throw ResponseError.unavailable("sensor_unavailable") }
    public func quarantine(_ ctx: ActionContext) async throws { throw ResponseError.unavailable("sensor_unavailable") }
    public func collectProcesses(_ ctx: ActionContext) async throws -> JSONValue { throw ResponseError.unavailable("sensor_unavailable") }
    public func contain(_ ctx: ActionContext) async throws -> JSONValue { throw ResponseError.unavailable("sensor_unavailable") }
    public func hunt(_ ctx: ActionContext) async throws -> JSONValue { throw ResponseError.unavailable("sensor_unavailable") }
    public func update(_ ctx: ActionContext) async throws -> JSONValue { throw ResponseError.unavailable("responder_unavailable") }
    public func cleanup(_ ctx: ActionContext) async throws -> JSONValue { throw ResponseError.unavailable("responder_unavailable") }
}

/// Verifies and runs signed console commands, at most once each.
public actor CommandExecutor {
    let store: LocalStore
    let health: HealthMonitor
    let link: FleetLink
    let isolation: any IsolationControlling
    let responder: any SensorResponding
    let shell: any ShellLaunching
    /// Whether the applied, verified policy allows live shell (checked again by the console and the helper).
    let shellAllowed: @Sendable () async -> Bool
    /// Recent connections seen by the network filter (nil when the filter isn't running).
    let network: @Sendable () async -> JSONValue?
    let scanFiles: @Sendable () async -> JSONValue?

    public init(store: LocalStore, health: HealthMonitor, link: FleetLink, isolation: any IsolationControlling, responder: any SensorResponding,
                shell: any ShellLaunching = UnavailableShell(), shellAllowed: @escaping @Sendable () async -> Bool = { false },
                network: @escaping @Sendable () async -> JSONValue? = { nil },
                scanFiles: @escaping @Sendable () async -> JSONValue? = { nil }) {
        self.network = network
        self.scanFiles = scanFiles
        self.store = store
        self.health = health
        self.link = link
        self.isolation = isolation
        self.responder = responder
        self.shell = shell
        self.shellAllowed = shellAllowed
    }

    /// One poll: pin the key if needed, fetch pending commands, verify, run, report.
    /// Returns how many envelopes were handled. Never throws: failures retry next poll.
    @discardableResult
    public func pollAndRun(nowMicros: Int64) async -> Int {
        guard let pin = try? await link.ensureActionPin(), let deviceID = await link.enrolledDeviceID,
            let envelopes = try? await link.pollCommands()
        else { return 0 }
        let verifier = CommandVerifier(pin: pin, deviceID: deviceID)
        let trust = await link.consoleHost.map { RootTrust(pin: pin, deviceID: deviceID, consoleHost: $0) }
        for env in envelopes {
            let (id, status, detail, output) = await handle(env, verifier: verifier, trust: trust, nowMicros: nowMicros)
            if let id { try? await link.reportCommand(id: id, status: status, detail: detail, output: output) }
        }
        try? store.pruneCommands(nowMicros: nowMicros)
        return envelopes.count
    }

    func handle(_ env: Data, verifier: CommandVerifier, trust: RootTrust?, nowMicros: Int64) async -> (String?, String, String?, JSONValue?) {
        let verified: VerifiedCommand
        do {
            verified = try verifier.verify(envelope: env, nowMicros: nowMicros, seen: { (try? self.store.commandSeen($0)) ?? true })
        } catch let r as CommandRejection {
            // The ID is unverified here; it is only used to label the rejection for
            // the console, which accepts results solely for commands it delivered to us.
            recordLocally(action: "unverified", outcome: "rejected", detail: r.rawValue, nowMicros: nowMicros)
            return (Self.unverifiedID(env), "rejected", r.rawValue, nil)
        } catch {
            return (Self.unverifiedID(env), "rejected", "malformed", nil)
        }
        // Claim before acting: a crash mid-action can never run the command twice.
        guard (try? store.claimCommand(verified.id, action: verified.action.name, notAfterMicros: verified.notAfterMicros, nowMicros: nowMicros)) == true else {
            return (verified.id, "rejected", CommandRejection.replayed.rawValue, nil)
        }
        let ctx = trust.map { ActionContext(envelope: env, trust: $0) }
        let (status, detail, output) = await execute(verified.action, ctx)
        try? store.completeCommand(verified.id, outcome: status, detail: detail)
        recordLocally(action: verified.action.name, outcome: status, detail: detail, nowMicros: nowMicros)
        return (verified.id, status, detail, output)
    }

    func execute(_ action: ResponseAction, _ ctx: ActionContext?) async -> (String, String?, JSONValue?) {
        do {
            if case .collectDiagnostics = action { return ("succeeded", nil, await diagnostics()) }
            // Unprivileged: the daemon reads /Applications itself.
            if case .collectSoftware = action { return ("succeeded", nil, SoftwareInventory.collect()) }
            if case .collectNetwork = action {
                guard let out = await network() else { return ("rejected", "network_filter_unavailable", nil) }
                return ("succeeded", nil, out)
            }
            guard let ctx else { return ("failed", "no_console_host", nil) }
            switch action {
            case .collectDiagnostics:
                return ("succeeded", nil, await diagnostics())
            case .collectSoftware:
                return ("succeeded", nil, SoftwareInventory.collect())
            case .collectNetwork:
                return ("succeeded", nil, await network() ?? .null)
            case .isolate:
                try await isolation.isolate(ctx)
                return ("succeeded", "isolated; only \(ctx.trust.consoleHost) is reachable", nil)
            case .release:
                try await isolation.release(ctx)
                return ("succeeded", "network access restored", nil)
            case .killProcess(let pid, _):
                try await responder.kill(ctx)
                return ("succeeded", "process \(pid) terminated", nil)
            case .quarantineFile:
                try await responder.quarantine(ctx)
                return ("succeeded", "file quarantined", nil)
            case .collectProcesses:
                let out = try await responder.collectProcesses(ctx)
                return ("succeeded", nil, out)
            case .containExecutable:
                let out = try await responder.contain(ctx)
                return ("succeeded", nil, out)
            case .hunt:
                let out = try await responder.hunt(ctx)
                return ("succeeded", nil, out)
            case .removePersistence, .killProcessTree:
                let out = try await responder.cleanup(ctx)
                return ("succeeded", out["detail"]?.stringValue, out)
            case .collectForensics:
                let out = try await responder.cleanup(ctx)
                return ("succeeded", nil, out)
            case .scanFiles:
                // Daemon-run: the responder hashes, the daemon matches against the malware list and raises FILE-001.
                guard let out = await scanFiles(), out["status"] == "ok" else { return ("rejected", "responder_unavailable", nil) }
                let n = out["matches"]?.intValue ?? 0
                return ("succeeded", "\(out["files_hashed"]?.intValue ?? 0) files checked, \(n) known-malware match\(n == 1 ? "" : "es")", out)
            case .updateAgent(let version, _, _):
                // The responder verifies and installs, then restarts the agent shortly after this result is reported.
                let out = try await responder.update(ctx)
                return ("succeeded", out["detail"]?.stringValue ?? "updating to \(version)", out)
            case .shellOpen:
                guard await shellAllowed() else { return ("rejected", "shell_not_allowed_by_policy", nil) }
                try await shell.open(ctx)
                return ("succeeded", "shell session started", nil)
            }
        } catch ResponseError.unavailable(let why) {
            return ("rejected", why, nil)
        } catch ResponseError.failed(let why) {
            return ("failed", String(why.prefix(256)), nil)
        } catch {
            return ("failed", "internal_error", nil)
        }
    }

    /// Bounded health and coverage snapshot. No credentials, paths or event content.
    func diagnostics() async -> JSONValue {
        let state = await health.current()
        let snap = await health.snapshotValue()
        let fleet = await link.status()
        let counters = (try? FleetReporting.counters(snap, store: store)) ?? [:]
        return [
            "collected_at": .string(UTCTimestamp.format(micros: UTCTimestamp.micros(Date()))),
            "agent": ["platform": "macos", "version": .string(link.agentVersion), "os": .string(link.osVersion)],
            "protection": [
                "status": .string(state.status.rawValue),
                "reasons": .array(state.reasons.prefix(16).map { .string($0.rawValue) }),
                "fda_remaining_seconds": .int(Int64(state.fdaRemainingSeconds)),
            ],
            "coverage": .object(FleetReporting.coverage(snap).mapValues { JSONValue.string($0) }),
            "counters": .object(counters.mapValues { JSONValue.int($0) }),
            "store": ["events": .int(Int64((try? store.eventCount()) ?? -1))],
            "fleet": ["enrolled": .bool(fleet.enrolled), "paused": .bool(fleet.paused)],
        ]
    }

    func recordLocally(action: String, outcome: String, detail: String?, nowMicros: Int64) {
        let payload: JSONValue = ["kind": "response.action", "action": .string(action), "outcome": .string(outcome),
                                  "detail": detail.map { .string(String($0.prefix(256))) } ?? .null]
        _ = try? store.insertEvent(id: "action-\(nowMicros)-\(UUID().uuidString.prefix(8))", occurredAt: nowMicros, observedAt: nowMicros,
                                   kind: "response.action", processInstanceID: nil, payload: payload, priority: 1)
    }

    static func unverifiedID(_ env: Data) -> String? {
        guard let o = (try? StrictJSON.parse(env, maxBytes: CommandVerifier.maxEnvelopeBytes))?.objectValue,
            let p = o["payload"]?.stringValue.flatMap({ Data(base64Encoded: $0) }),
            let id = (try? StrictJSON.parse(p, maxBytes: CommandVerifier.maxEnvelopeBytes))?["command_id"]?.stringValue, id.utf8.count == 36
        else { return nil }
        return id
    }
}


/// Daemon -> root component over XPC. The connection pins the component's code
/// signature; replies are bounded and strictly parsed.
public final class PrivilegedComponentClient: IsolationControlling, SensorResponding, ShellLaunching, @unchecked Sendable {
    let service: String
    let requirement: String
    let unavailableCode: String

    public init(service: String, requirement: String, unavailableCode: String) {
        self.service = service
        self.requirement = requirement
        self.unavailableCode = unavailableCode
    }

    public func isolate(_ ctx: ActionContext) async throws { _ = try await send(ctx) }
    public func release(_ ctx: ActionContext) async throws { _ = try await send(ctx) }
    public func kill(_ ctx: ActionContext) async throws { _ = try await send(ctx) }
    public func quarantine(_ ctx: ActionContext) async throws { _ = try await send(ctx) }
    public func open(_ ctx: ActionContext) async throws { _ = try await send(ctx) }
    public func collectProcesses(_ ctx: ActionContext) async throws -> JSONValue { try await send(ctx) ?? .null }
    public func contain(_ ctx: ActionContext) async throws -> JSONValue { try await send(ctx) ?? .null }
    public func hunt(_ ctx: ActionContext) async throws -> JSONValue { try await send(ctx) ?? .null }
    public func update(_ ctx: ActionContext) async throws -> JSONValue { try await send(ctx) ?? .null }
    public func cleanup(_ ctx: ActionContext) async throws -> JSONValue { try await send(ctx) ?? .null }

    @discardableResult
    func send(_ ctx: ActionContext) async throws -> JSONValue? {
        guard !requirement.isEmpty, let env = try? StrictJSON.parse(ctx.envelope, maxBytes: CommandVerifier.maxEnvelopeBytes),
            let trust = try? StrictJSON.parse(JSONEncoder().encode(ctx.trust))
        else { throw ResponseError.unavailable(unavailableCode) }
        let request = JSONValue.object(["envelope": env, "trust": trust]).canonicalData()
        let reply = await call(request)
        return try Self.interpret(reply, unavailable: unavailableCode)
    }

    @discardableResult
    static func interpret(_ reply: Data?, unavailable: String) throws -> JSONValue? {
        guard let reply, let o = (try? StrictJSON.parse(reply, maxBytes: 300 * 1024))?.objectValue,
            let status = o["status"]?.stringValue, let detail = o["detail"]?.stringValue
        else { throw ResponseError.unavailable(unavailable) }
        switch status {
        case "succeeded": return o["output"]
        case "rejected": throw ResponseError.unavailable(detail)
        default: throw ResponseError.failed(detail)
        }
    }

    /// Read-only telemetry from the component (nil if unavailable or malformed).
    public func snapshot(_ kind: String) async -> JSONValue? {
        guard !requirement.isEmpty else { return nil }
        let reply = await exchange { proxy, done in proxy.snapshot(kind) { done($0) } }
        guard let reply, let o = (try? StrictJSON.parse(reply, maxBytes: 8 * 1024 * 1024))?.objectValue, o["kind"]?.stringValue == kind else { return nil }
        return o["data"]
    }

    /// Hands the console-signed device policy to the component (it verifies it itself).
    public func applyConfig(envelope: Data, trust: RootTrust) async -> Bool {
        guard !requirement.isEmpty, let env = try? StrictJSON.parse(envelope, maxBytes: CommandVerifier.maxEnvelopeBytes),
            let t = try? StrictJSON.parse(JSONEncoder().encode(trust))
        else { return false }
        let request = JSONValue.object(["envelope": env, "trust": t]).canonicalData()
        let reply = await exchange { proxy, done in proxy.applyConfig(request) { done($0) } }
        return reply.flatMap { try? StrictJSON.parse($0, maxBytes: 4096) }?["status"]?.stringValue == "succeeded"
    }

    func call(_ request: Data) async -> Data? {
        await exchange { proxy, done in proxy.perform(request) { done($0) } }
    }

    func exchange(_ body: @escaping @Sendable (HachimanPrivilegedXPC, @escaping @Sendable (Data?) -> Void) -> Void) async -> Data? {
        await withCheckedContinuation { (cont: CheckedContinuation<Data?, Never>) in
            let box = XPCConnectionBox(NSXPCConnection(machServiceName: service, options: [.privileged]))
            let conn = box.conn
            conn.remoteObjectInterface = NSXPCInterface(with: HachimanPrivilegedXPC.self)
            conn.setCodeSigningRequirement(requirement)
            let once = OnceFlag()
            let finish: @Sendable (Data?) -> Void = { d in
                if once.claim() { cont.resume(returning: d); box.conn.invalidate() }
            }
            conn.resume()
            guard let proxy = conn.remoteObjectProxyWithErrorHandler({ _ in finish(nil) }) as? HachimanPrivilegedXPC else { return finish(nil) }
            body(proxy, finish)
            DispatchQueue.global().asyncAfter(deadline: .now() + 30) { finish(nil) }
        }
    }
}

/// NSXPCConnection is thread-safe but not Sendable-annotated.
final class XPCConnectionBox: @unchecked Sendable {
    let conn: NSXPCConnection
    init(_ c: NSXPCConnection) { conn = c }
}

final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func claim() -> Bool { lock.withLock { defer { done = true }; return !done } }
}
