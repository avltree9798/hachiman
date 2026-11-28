import Foundation
import HachimanActions
import HachimanDomain
import HachimanIPC
import HachimanResponse
import NetworkExtension

// Hachiman Network Filter: a Network Extension content-filter system extension.
// It enforces isolation only when the console sends a signed command, which it
// verifies itself against its own pinned trust (a compromised daemon cannot
// isolate or release on its own). Only the daemon may connect to its service.

let info = Bundle.main.infoDictionary ?? [:]
guard let team = info["HachimanTeamID"] as? String, team.utf8.count == 10,
    let daemonReq = try? PeerRequirement.daemon(teamID: team).requirementString,
    let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "\(team).\(HachimanIdentity.prefix)")
else {
    FileHandle.standardError.write(Data("hachiman-netfilter: missing team identity or group container; refusing to start\n".utf8))
    exit(78)
}

let stateDir = try PrivateDirectory.ensure(container.appending(path: "NetworkFilter").path)
let trust = RootTrustStore(path: stateDir.appending(path: "trust.json").path)
let runtime = IsolationRuntime.shared
runtime.configure(store: IsolationStateStore(path: stateDir.appending(path: "isolation.json").path),
                  fallbackConsoleHost: (try? trust.load())?.consoleHost)

runtime.configureBlocklist(path: stateDir.appending(path: "blocklist.json").path)
let gate = PrivilegedGate(trust: trust, ledger: ReplayLedger(path: stateDir.appending(path: "replay.json").path))
let configHandler = PrivilegedConfigHandler(trust: trust, statePath: stateDir.appending(path: "config-state.json").path,
                                            now: { Int64(Date().timeIntervalSince1970 * 1_000_000) }) { cfg in
    try runtime.setBlocklist(Blocklist(domains: cfg.blockedDomains, addresses: cfg.blockedIPs))
}
let handler = PrivilegedRequestHandler(component: .network, gate: gate, now: { Int64(Date().timeIntervalSince1970 * 1_000_000) }) { cmd in
    guard let host = (try? trust.load())?.consoleHost else { throw ResponseFailure.trustMissing }
    switch cmd.action {
    case .isolate:
        try runtime.set(IsolationState(isolated: true, consoleHost: host, allowedAddresses: [], commandID: cmd.id,
                                       sinceMicros: Int64(Date().timeIntervalSince1970 * 1_000_000)))
        runtime.refreshAddresses()
        return PrivilegedResult("isolated; only \(host) is reachable")
    case .release:
        try runtime.set(.open)
        return PrivilegedResult("network access restored")
    default:
        throw ResponseFailure.ioError  // unreachable: the handler only passes this component's actions
    }
}

let control = PrivilegedListener(
    machServiceName: HachimanIdentity.privilegedService(teamID: team, component: HachimanIdentity.netfilter),
    daemonRequirement: daemonReq, handler: handler,
    snapshots: ["network": {
        let (flows, dropped) = runtime.flows.drain()
        return ["flows": (try? StrictJSON.parse(JSONEncoder().encode(flows), maxBytes: 8 * 1024 * 1024)) ?? .array([]),
                "dropped": .int(Int64(dropped)), "blocklist_size": .int(Int64(runtime.blocklist.domains.count + runtime.blocklist.addresses.count))]
    }],
    configHandler: configHandler)

// Keep the console's addresses current while isolated (CDN addresses change).
let refresh = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
refresh.schedule(deadline: .now() + 300, repeating: 300)
refresh.setEventHandler { if runtime.state.isolated { runtime.refreshAddresses() } }
refresh.resume()

autoreleasepool { NEProvider.startSystemExtensionMode() }
control.resume()
dispatchMain()
