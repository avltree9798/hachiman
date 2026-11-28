import Darwin
import Foundation
import HachimanActions
import HachimanIPC
import HachimanResponse
import HachimanSync

// hachiman-responder: the root helper for response actions (kill process,
// quarantine file, process list, live shell). It accepts connections only from
// the daemon (pinned signature) and verifies every console-signed command itself
// against its own root-owned trust. Live shell additionally needs this Mac's
// local opt-in (sudo hachimanctl shell allow); input is verified chunk by chunk
// and everything typed and printed is recorded by the console.

guard geteuid() == 0 else {
    FileHandle.standardError.write(Data("hachiman-responder must run as root (launchd)\n".utf8))
    exit(78)
}
guard let team = Bundle.main.object(forInfoDictionaryKey: "HachimanTeamID") as? String, team.utf8.count == 10,
    let daemonReq = try? PeerRequirement.daemon(teamID: team).requirementString
else {
    FileHandle.standardError.write(Data("hachiman-responder: no build-time team identity; refusing to start\n".utf8))
    exit(78)
}

let dir: URL
do { dir = try PrivateDirectory.ensure("/Library/Application Support/Hachiman/Responder") } catch {
    FileHandle.standardError.write(Data("hachiman-responder: cannot create its private state directory\n".utf8))
    exit(74)
}
let trust = RootTrustStore(path: dir.appending(path: "trust.json").path)
let gate = PrivilegedGate(trust: trust, ledger: ReplayLedger(path: dir.appending(path: "replay.json").path))
// The device credential belongs to the daemon's service account; read it as that owner.
let serviceUID: uid_t = getpwnam("_hachiman").map { $0.pointee.pw_uid } ?? uid_t.max
let credentials = FileCredentialStore(directory: "/Library/Application Support/Hachiman/daemon/fleet", owner: serviceUID)

final class Busy: @unchecked Sendable {
    private let lock = NSLock()
    private var active = false
    func claim() -> Bool { lock.withLock { if active { return false }; active = true; return true } }
    func release() { lock.withLock { active = false } }
}
let busy = Busy()

let vault = FileQuarantine(vault: dir.appending(path: "Quarantine"))
let processWatch = ProcessWatch()
let fileScan = FileScan()

let handler = PrivilegedRequestHandler(component: .responder, gate: gate, now: { Int64(Date().timeIntervalSince1970 * 1_000_000) }) { cmd in
    switch cmd.action {
    case .killProcess(let pid, let start):
        try ProcessResponder().kill(pid: pid, expectedStartMicros: start)
        return PrivilegedResult("process \(pid) terminated")
    case .quarantineFile(let path, let sha):
        let rec = try vault.quarantine(path: path, sha256: sha, commandID: cmd.id)
        return PrivilegedResult("quarantined (\(rec.sizeBytes) bytes)")
    case .collectProcesses:
        return PrivilegedResult("process list collected", output: ProcessInventory.collect())
    case .hunt(let type, let value):
        guard let q = HuntQuery(type: type, value: value) else { throw ResponseFailure.ioError }
        let out = Hunt.run(q)
        return PrivilegedResult("\(out["matches"]?.arrayValue?.count ?? 0) match(es)", output: out)
    case .containExecutable(let sha, let quarantine):
        let out = Containment(vault: vault).contain(sha256: sha, quarantine: quarantine, commandID: cmd.id)
        return PrivilegedResult("killed \(out.killed.count) process(es), quarantined \(out.quarantined.count) file(s)", output: out.json)
    case .removePersistence(let path, let sha):
        let detail = try PersistenceRemoval(vault: vault).remove(plistPath: path, sha256: sha, commandID: cmd.id)
        return PrivilegedResult(detail, output: ["detail": .string(detail)])
    case .killProcessTree(let pid, let start):
        let r = try ProcessTree.kill(pid: pid, startMicros: start)
        let detail = "killed \(r.killed) process(es)" + (r.skipped > 0 ? ", \(r.skipped) already gone or protected" : "")
        return PrivilegedResult(detail, output: ["detail": .string(detail), "killed": .int(Int64(r.killed)), "skipped": .int(Int64(r.skipped))])
    case .collectForensics:
        return PrivilegedResult("forensic snapshot collected", output: Forensics.collect())
    case .updateAgent(let version, let sha, let size):
        guard let t = try trust.load(), let stored = try? credentials.load(), stored.deviceID == t.deviceID else { throw ResponseFailure.trustMissing }
        guard busy.claim() else { throw ResponseFailure.sessionBusy }
        defer { busy.release() }
        let current = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.0.0"
        let staging = try PrivateDirectory.ensure(dir.appending(path: "Updates").path)
        guard let base = URL(string: "https://\(t.consoleHost)") else { throw ResponseFailure.trustMissing }
        let api = try APIClient(baseURL: base, transport: URLSessionTransport(allowedHost: t.consoleHost))
        let detail = try AgentUpdater(teamID: team, currentVersion: current, layout: .init(stagingDirectory: staging.path),
                                      download: AgentUpdater.consoleDownload(api: api, credential: stored.credential))
            .run(version: version, sha256: sha, size: size)
        // Let the daemon report this result, then restart it on the new binary. This
        // responder exits too; launchd starts the new one on the next request.
        DispatchQueue.global().asyncAfter(deadline: .now() + 20) {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            p.arguments = ["kickstart", "-k", "system/\(HachimanIdentity.daemon)"]
            try? p.run()
            p.waitUntilExit()
            exit(0)
        }
        return PrivilegedResult(detail, output: ["detail": .string(detail), "version": .string(version)])
    case .shellOpen(let sessionID, let maxSeconds):
        guard ShellOptIn().isAllowed else { throw ResponseFailure.notOptedIn }
        guard let t = try trust.load(), let stored = try? credentials.load(), stored.deviceID == t.deviceID,
            let base = URL(string: "https://\(t.consoleHost)")
        else { throw ResponseFailure.trustMissing }
        guard busy.claim() else { throw ResponseFailure.sessionBusy }
        let api = try APIClient(baseURL: base, transport: URLSessionTransport(allowedHost: t.consoleHost))
        let session = ShellSession(
            verifier: ShellInputVerifier(pin: t.pin, deviceID: t.deviceID, sessionID: sessionID),
            transport: ConsoleShellTransport(api: api, credential: stored.credential, sessionID: sessionID),
            maxSeconds: maxSeconds)
        Task.detached {
            let outcome = await session.run()
            FileHandle.standardError.write(Data("hachiman-responder: session \(sessionID) ended: \(outcome.reason)\n".utf8))
            busy.release()
        }
        return PrivilegedResult("shell session started")
    default:
        throw ResponseFailure.ioError  // unreachable: the handler only passes this component's actions
    }
}

let listener = PrivilegedListener(machServiceName: HachimanIdentity.privilegedService(teamID: team, component: HachimanIdentity.responder),
                                  daemonRequirement: daemonReq, handler: handler,
                                  snapshots: ["persistence": { (try? PersistenceInventory.encode(PersistenceInventory.collect())) ?? .null },
                                              "process_new": { processWatch.poll() },
                                              "file_hashes": { fileScan.scan() }])
listener.resume()
withExtendedLifetime(listener) { dispatchMain() }
