import Foundation
import HachimanResponse
import Network
import NetworkExtension
import Security

/// Network isolation for Hachiman. A pass-through until the console sends a
/// signed `isolate`; then only the console (HTTPS), DNS, DHCP and loopback are
/// allowed, for new AND existing connections, until a signed `release`.
/// The state is persisted, so isolation survives reboots.
final class FilterDataProvider: NEFilterDataProvider {
    /// Re-inspect each flow at least every 256 KiB so isolation also cuts
    /// connections that were open before it started.
    static let peekBytes = 256 * 1024

    override func startFilter(completionHandler: @escaping @Sendable (Error?) -> Void) {
        let any = NENetworkRule(remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0,
                                protocol: .any, direction: .any)
        let settings = NEFilterSettings(rules: [NEFilterRule(networkRule: any, action: .filterData)], defaultAction: .allow)
        apply(settings) { completionHandler($0) }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {
        completionHandler()
    }

    static func facts(_ flow: NEFilterFlow) -> FlowFacts? {
        guard let s = flow as? NEFilterSocketFlow else { return nil }
        var address: String?
        var port = 0
        if case let .hostPort(host, p)? = s.remoteFlowEndpoint {
            port = Int(p.rawValue)
            switch host {
            case .ipv4(let a): address = "\(a)"
            case .ipv6(let a): address = "\(a)"
            default: address = nil  // a name endpoint: matched via remoteHostname instead
            }
        }
        return FlowFacts(remoteHost: s.remoteHostname, remoteAddress: address, remotePort: port, isUDP: s.socketProtocol == IPPROTO_UDP)
    }

    func verdict(_ flow: NEFilterFlow) -> NetworkVerdict {
        let rt = IsolationRuntime.shared
        guard let f = Self.facts(flow) else { return rt.state.isolated ? .dropIsolated : .allow }
        return NetworkVerdict.decide(f, isolation: rt.state, blocklist: rt.blocklist)
    }

    func allowed(_ flow: NEFilterFlow) -> Bool { verdict(flow) == .allow }

    static func pid(_ flow: NEFilterFlow) -> Int32 {
        guard let data = flow.sourceAppAuditToken, data.count == MemoryLayout<audit_token_t>.size else { return 0 }
        let token = data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        return Int32(bitPattern: token.val.5)  // what libbsm's audit_token_to_pid returns
    }

    /// Code-signing identifier of the flow's process, from its audit token (cached per process instance).
    static func app(_ flow: NEFilterFlow) -> String? {
        guard let data = flow.sourceAppAuditToken, data.count == MemoryLayout<audit_token_t>.size else { return nil }
        let token = data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        return SigningCache.shared.identifier(token: data, key: "\(token.val.5):\(token.val.7)")
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        let v = verdict(flow)
        if let f = Self.facts(flow) {
            IsolationRuntime.shared.flows.append(FlowRecord(
                atMicros: Int64(Date().timeIntervalSince1970 * 1_000_000), pid: Self.pid(flow), app: Self.app(flow),
                remoteHost: f.remoteHost, remoteAddress: f.remoteAddress, remotePort: f.remotePort, proto: f.isUDP ? "udp" : "tcp",
                verdict: v.rawValue))
        }
        guard v == .allow else { return .drop() }
        return .filterDataVerdict(withFilterInbound: true, peekInboundBytes: Self.peekBytes, filterOutbound: true, peekOutboundBytes: Self.peekBytes)
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        allowed(flow) ? NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: Self.peekBytes) : .drop()
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        allowed(flow) ? NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: Self.peekBytes) : .drop()
    }

    override func handleInboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict { allowed(flow) ? .allow() : .drop() }
    override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict { allowed(flow) ? .allow() : .drop() }
}

/// Shared isolation state for the provider and the control listener.
final class IsolationRuntime: @unchecked Sendable {
    static let shared = IsolationRuntime()
    private let lock = NSLock()
    private var current = IsolationState.open
    private(set) var store: IsolationStateStore?
    private var currentBlocklist = Blocklist.empty
    private var blocklistPath: String?
    let flows = FlowRing(capacity: 4096)

    var state: IsolationState { lock.withLock { current } }
    var blocklist: Blocklist { lock.withLock { currentBlocklist } }

    /// Restores the last applied blocklist (persisted so it survives restarts).
    func configureBlocklist(path: String) {
        let saved = FileManager.default.contents(atPath: path).flatMap { try? JSONDecoder().decode(Blocklist.self, from: $0) }
        lock.withLock {
            blocklistPath = path
            currentBlocklist = saved ?? .empty
        }
    }

    func setBlocklist(_ b: Blocklist) throws {
        guard let path = lock.withLock({ blocklistPath }) else { throw ResponseFailure.ioError }
        let data = try JSONEncoder().encode(b)
        let tmp = path + ".tmp"
        guard FileManager.default.createFile(atPath: tmp, contents: data, attributes: [.posixPermissions: 0o600]),
            rename(tmp, path) == 0 else { throw ResponseFailure.ioError }
        lock.withLock { currentBlocklist = b }
    }

    func configure(store: IsolationStateStore, fallbackConsoleHost: String?) {
        let loaded = (try? store.load(fallbackConsoleHost: fallbackConsoleHost)) ?? IsolationState(
            isolated: true, consoleHost: fallbackConsoleHost, allowedAddresses: [], commandID: nil, sinceMicros: 0)
        lock.withLock {
            self.store = store
            current = loaded
        }
        if loaded.isolated { refreshAddresses() }
    }

    func set(_ s: IsolationState) throws {
        guard let store = lock.withLock({ self.store }) else { throw ResponseFailure.ioError }
        try store.save(s)  // persist first: never isolate in memory only
        lock.withLock { current = s }
    }

    /// Resolve the console's addresses so flows without a hostname can still reach it.
    func refreshAddresses() {
        guard let host = state.consoleHost else { return }
        var hints = addrinfo(ai_flags: 0, ai_family: AF_UNSPEC, ai_socktype: SOCK_STREAM, ai_protocol: 0, ai_addrlen: 0,
                             ai_canonname: nil, ai_addr: nil, ai_next: nil)
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, "443", &hints, &res) == 0, let first = res else { return }
        defer { freeaddrinfo(res) }
        var out: [String] = []
        var p: UnsafeMutablePointer<addrinfo>? = first
        while let a = p, out.count < 32 {
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(a.pointee.ai_addr, a.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                out.append(String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
            }
            p = a.pointee.ai_next
        }
        lock.withLock {
            guard current.isolated else { return }
            current.allowedAddresses = Array(Set(out)).sorted()
        }
        if let s = Optional(state), s.isolated { try? store?.save(s) }
    }
}


/// Bounded cache: pid + pid version (from the audit token) -> signing identifier.
final class SigningCache: @unchecked Sendable {
    static let shared = SigningCache()
    private let lock = NSLock()
    private var map: [String: String] = [:]

    func identifier(token: Data, key: String) -> String? {
        if let hit = lock.withLock({ map[key] }) { return hit.isEmpty ? nil : hit }
        var code: SecCode?
        var ident = ""
        if SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: token] as CFDictionary, [], &code) == errSecSuccess, let code {
            var staticCode: SecStaticCode?
            var info: CFDictionary?
            if SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
                SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess {
                ident = ((info as? [String: Any])?[kSecCodeInfoIdentifier as String] as? String) ?? ""
            }
        }
        lock.withLock {
            if map.count > 2048 { map.removeAll() }
            map[key] = ident
        }
        return ident.isEmpty ? nil : ident
    }
}
