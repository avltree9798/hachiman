import Darwin
import Foundation
import HachimanDaemonCore
import HachimanDomain
import HachimanIPC
import HachimanResponse
import HachimanRules
import HachimanStore
import HachimanSync

// hachimand — dedicated non-root daemon (REQ-EPT-030). It owns the private
// database, outbox and service credential. It has no root, FDA or ES entitlement.

guard geteuid() != 0 else {
    FileHandle.standardError.write(Data("hachimand must not run as root; use the installer-provisioned service account\n".utf8))
    exit(78)  // EX_CONFIG
}

let config = DaemonConfiguration.load()
let store: LocalStore
do {
    store = try LocalStore.open(at: StoreLocation(directory: config.dataDirectory))
    try store.recoverInflight()
} catch {
    FileHandle.standardError.write(Data("hachimand: cannot open private store: \(error)\n".utf8))
    exit(74)  // EX_IOERR
}

let rules: [Rule]
do {
    rules = try RuleBundle.decode(Data(contentsOf: URL(fileURLWithPath: config.ruleBundlePath))).rules
} catch {
    // Without rules the daemon still records events and health, but must not report protected.
    FileHandle.standardError.write(Data("hachimand: rule bundle unavailable: \(error)\n".utf8))
    rules = []
}

let health = HealthMonitor()
let pipeline = DetectionPipeline(
    store: store, rules: rules, deviceID: config.deviceID, iocs: .empty, capabilities: SensorCapabilities.macOSBaseline,
    agents: .init([]), selfProcesses: [], platform: .macos)
await pipeline.setProductionMode(true)

// Fleet link: the device credential lives only in the daemon's private
// directory (0600, owned by the service account). The enrolment token is never
// stored; it arrives once over the authenticated admin XPC call.
let osv = ProcessInfo.processInfo.operatingSystemVersion
let fleet = FleetLink(
    store: store, credentials: FileCredentialStore(directory: config.dataDirectory + "/fleet"),
    transportFactory: { URLSessionTransport(allowedHost: $0) },
    agentVersion: (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "0.0.0",
    osVersion: "\(osv.majorVersion).\(osv.minorVersion).\(osv.patchVersion)")
// Response actions: isolation is enforced by the network filter extension and
// kill/quarantine by the sensor. Each connection pins that component's code
// signature; the component re-verifies the console's signature itself. If a
// component isn't installed the Mac reports the action as unavailable.
func component(_ identifier: String, unavailable: String) -> PrivilegedComponentClient {
    let team = (Bundle.main.object(forInfoDictionaryKey: "HachimanTeamID") as? String) ?? ""
    let req = (try? PeerRequirement(teamID: team, identifier: identifier))?.requirementString ?? ""
    return PrivilegedComponentClient(service: HachimanIdentity.privilegedService(teamID: team, component: identifier),
                                     requirement: req, unavailableCode: unavailable)
}
let filterClient = component(HachimanIdentity.netfilter, unavailable: "isolation_unavailable")
// Every verified policy is also handed to the network filter, which verifies it
// itself before applying the blocklist.
let policy = PolicyApplier(store: store, link: fleet, pipeline: pipeline, forward: { envelope, pin, device in
    guard let host = await fleet.consoleHost else { return }
    _ = await filterClient.applyConfig(envelope: envelope, trust: RootTrust(pin: pin, deviceID: device, consoleHost: host))
})
await policy.restore()

// Network telemetry: connections seen by the filter; blocked attempts feed NET-001.
let network = NetworkMonitor(pipeline: pipeline, fetch: {
    guard let v = await filterClient.snapshot("network"), let flows = v["flows"] else { return nil }
    return try? JSONDecoder().decode([FlowRecord].self, from: flows.canonicalData())
})
let networkTask = Task.detached {
    while !Task.isCancelled {
        await network.poll(nowMicros: UTCTimestamp.micros(Date()))
        try? await Task.sleep(for: .seconds(30))
    }
}
// File reputation: the deployment's known-malware hashes (signed pages from the console),
// matched on this Mac against running programs (EXEC-003) and files on disk (FILE-001).
let responderClient = component(HachimanIdentity.responder, unavailable: "responder_unavailable")
let malware = MalwareHashes(link: fleet, pipeline: pipeline, path: config.dataDirectory + "/malware-hashes.txt")
await malware.loadSaved()
let fileScanner = FileScanner(pipeline: pipeline, fetch: { await responderClient.snapshot("file_hashes") })
let executor = CommandExecutor(
    store: store, health: health, link: fleet,
    isolation: filterClient,
    responder: component(HachimanIdentity.responder, unavailable: "responder_unavailable"),
    shell: component(HachimanIdentity.responder, unavailable: "responder_unavailable"),
    shellAllowed: { await policy.current?.allowLiveShell == true },
    network: { await network.reportIfReachable() },
    scanFiles: { await fileScanner.scan(nowMicros: UTCTimestamp.micros(Date())) })
let reputationTask = Task.detached {
    var lastScan = Date.distantPast
    while !Task.isCancelled {
        // A new list triggers a scan; otherwise scan once a day (only changed files are re-hashed).
        let fresh = await malware.sync()
        if (fresh ?? 0) > 0 || Date().timeIntervalSince(lastScan) > 86_400, await malware.count > 0 {
            _ = await fileScanner.scan(nowMicros: UTCTimestamp.micros(Date()))
            lastScan = Date()
        }
        try? await Task.sleep(for: .seconds(1800))
    }
}
// Security posture (FileVault, SIP, Gatekeeper, firewall, updates, remote access…),
// refreshed every 6 hours off the heartbeat path and reported with each heartbeat.
actor PostureCache {
    var report: [String: JSONValue]?
    func set(_ r: [String: JSONValue]) { report = r }
}
let postureCache = PostureCache()
let postureTask = Task.detached {
    while !Task.isCancelled {
        await postureCache.set(MacPosture.report(PostureProbe.collectLive()))
        try? await Task.sleep(for: .seconds(6 * 3600))
    }
}
// Tamper protection: our own signatures and the installed rule bundle, every 10 minutes.
let tamper = TamperMonitor(pipeline: pipeline, check: {
    let team = (Bundle.main.object(forInfoDictionaryKey: "HachimanTeamID") as? String) ?? ""
    let req = { (id: String) in (try? PeerRequirement(teamID: team, identifier: id))?.requirementString ?? "anchor apple and !anchor apple" }
    var failures = SelfIntegrity.selfValid(requirement: req(HachimanIdentity.daemon)) ? [] : ["signature_invalid:hachimand"]
    failures += SelfIntegrity.check(
        binaries: [("/Library/Application Support/Hachiman/bin/hachiman-responder", req(HachimanIdentity.responder))],
        rulesPath: config.ruleBundlePath,
        expectedRulesSHA256: Bundle.main.object(forInfoDictionaryKey: "HachimanRulesSHA256") as? String)
    return failures
})
let tamperTask = Task.detached {
    while !Task.isCancelled {
        await tamper.poll(nowMicros: UTCTimestamp.micros(Date()))
        try? await Task.sleep(for: .seconds(600))
    }
}
let fleetSync = FleetSync(link: fleet, health: health, store: store, executor: executor, policy: policy,
                          posture: { await postureCache.report })

// Persistence watching without Endpoint Security: the root responder snapshots
// launchd items (every user's too); changes feed the same rules ES events would.
let persistence = PersistenceMonitor(store: store, pipeline: pipeline, fetch: {
    guard let v = await responderClient.snapshot("persistence") else { return nil }
    return try? PersistenceInventory.decode(v)
})
// Process starts without Endpoint Security: new processes (with arguments, evaluated
// in memory only) feed the same process rules, plus command-line behaviour rules.
// While the ES sensor is protected it reports every process start itself; the poller then only
// feeds the command-line rules (ES doesn't capture arguments), so nothing alerts twice.
let processes = ProcessPoller(pipeline: pipeline, fetch: { await responderClient.snapshot("process_new") },
                              sensorCoversProcesses: { await health.current().status == .protected })
let processTask = Task.detached {
    while !Task.isCancelled {
        await processes.poll(nowMicros: UTCTimestamp.micros(Date()))
        try? await Task.sleep(for: .seconds(3))
    }
}
let persistenceTask = Task.detached {
    while !Task.isCancelled {
        await persistence.poll(nowMicros: UTCTimestamp.micros(Date()))
        try? await Task.sleep(for: .seconds(60))
    }
}

let uiHandler = UIRequestHandler(
    store: store, statusProvider: { await health.current() },
    adminCheck: { UserAuthorisation.isAdmin(uid: $0) }, readerCheck: { UserAuthorisation.isAuthorisedReader(uid: $0, extra: config.authorisedReaderUIDs) },
    fleet: fleet)

let uiService = DaemonXPCService(name: XPCServices.ui, requirement: config.uiRequirement) { data, uid in
    do {
        let req = try UIRequest.decode(data)
        return try await uiHandler.handle(req, peerUID: uid).canonicalData()
    } catch HandlerError.forbidden {
        return XPCServices.errorReply("forbidden")
    } catch {
        return XPCServices.errorReply("invalid_request")
    }
}

let sensorService = DaemonXPCService(name: XPCServices.sensor, requirement: config.sensorRequirement) { data, _ in
    await SensorMessageRouter.route(data, pipeline: pipeline, health: health)
}

uiService.resume()
sensorService.resume()

// Health is re-evaluated at least every 60 s (REQ-EPT-019), and every
// transition is written durably as a HEALTH-001 event (REQ-EPT-021).
let monitorTask = Task.detached {
    while !Task.isCancelled {
        await health.tick(store: store)
        _ = try? store.enforceEventRetention(maxBytes: 1 << 30, maxAgeMicros: 7 * 86_400 * 1_000_000, nowMicros: UTCTimestamp.micros(Date()))
        try? await Task.sleep(for: .seconds(30))
    }
}

// Fleet sync: heartbeat (15 min ± jitter, immediately on a status change) and
// outbox upload (60 s). A no-op while unenrolled; failures only back off.
let syncTask = Task.detached {
    while !Task.isCancelled {
        await fleetSync.tick(nowSeconds: Int64(Date().timeIntervalSince1970))
        try? await Task.sleep(for: .seconds(15))
    }
}

// This file has top-level `await`, so it is an async main: the Swift runtime is
// already draining the main queue. dispatchMain() here aborts the process
// ("dispatch_main called from a block on the main queue"). Park this task instead;
// the XPC listeners and the detached loops above keep running.
while true {
    try? await Task.sleep(for: .seconds(3600))
}
