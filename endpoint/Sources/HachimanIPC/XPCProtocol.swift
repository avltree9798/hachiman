import Foundation

/// XPC surface. Each service exposes a single method that takes bounded JSON
/// `Data` and replies with `Data`, so no object graph is decoded from an
/// untrusted peer. Peers are authenticated with NSXPCConnection code-signing
/// requirements (see PeerRequirement); the daemon also checks the peer's
/// effective UID per method.
@objc public protocol HachimanDaemonXPC {
    func request(_ payload: Data, reply: @escaping @Sendable (Data) -> Void)
}

public enum XPCServices {
    public static let ui = HachimanIdentity.daemon + ".ui"
    public static let sensor = HachimanIdentity.daemon + ".sensor"
    public static let maxPayload = 512 * 1024

    public static func errorReply(_ code: String) -> Data { Data(#"{"error":"\#(code)"}"#.utf8) }
}

extension PeerRequirement {
    /// The daemon's designated identity; every client pins it.
    public static func daemon(teamID: String) throws -> PeerRequirement {
        try PeerRequirement(teamID: teamID, identifier: HachimanIdentity.daemon)
    }
}

/// Client-side XPC hardening shared by the app, CLI and sensor extension:
/// - `.privileged` lookup: resolves only system-domain Mach services (installed
///   by root via /Library/LaunchDaemons), so a per-user LaunchAgent cannot
///   register the same name and intercept requests.
/// - Server pinning: `setCodeSigningRequirement` makes every message fail unless
///   the peer is the Hachiman daemon signed by our Team ID.
/// - Fails closed: without a valid build-time Team ID no connection is made.
public struct XPCClientConfiguration: Sendable {
    public let serviceName: String
    public let requirement: String
    public let options: NSXPCConnection.Options

    static let knownServices: Set<String> = [XPCServices.ui, XPCServices.sensor]

    public init(service: String, teamID: String?) throws {
        guard Self.knownServices.contains(service) else { throw IPCError("unknown XPC service") }
        guard let teamID, !teamID.isEmpty else { throw IPCError("missing build-time Team ID") }
        serviceName = service
        requirement = try PeerRequirement.daemon(teamID: teamID).requirementString
        options = [.privileged]
    }

    /// Reads `HachimanTeamID` from the signed bundle's Info.plist, never from the environment or arguments.
    public static func bundleTeamID(info: [String: Any]? = Bundle.main.infoDictionary) -> String? {
        info?["HachimanTeamID"] as? String
    }

    /// Convenience for the main bundle; nil when the build carries no valid Team ID.
    public static func forMainBundle(service: String) -> XPCClientConfiguration? {
        try? XPCClientConfiguration(service: service, teamID: bundleTeamID())
    }

    public func makeConnection() -> NSXPCConnection {
        let conn = NSXPCConnection(machServiceName: serviceName, options: options)
        conn.setCodeSigningRequirement(requirement)
        conn.remoteObjectInterface = NSXPCInterface(with: HachimanDaemonXPC.self)
        return conn
    }
}

/// Every Hachiman bundle and signing identifier, in one place. Code-signing
/// requirements, XPC service names, the extension activation request, Xcode
/// specs, launchd and MDM templates must all agree (IdentityTests enforces it).
public enum HachimanIdentity {
    public static let prefix = "uk.co.avltree9798.hachiman"
    public static let app = prefix + ".app"
    public static let sensor = prefix + ".sensor"
    public static let daemon = prefix + ".daemon"
    public static let ctl = prefix + ".ctl"
    public static let companion = prefix + ".companion"
    public static let companionShare = prefix + ".companion.share"
    public static let keychainService = prefix + ".companion.credential"
    public static let netfilter = prefix + ".netfilter"
    public static let responder = prefix + ".responder"

    /// Mach service a root system extension vends to the daemon. System-extension
    /// service names must carry the team prefix.
    public static func privilegedService(teamID: String, component: String) -> String { "\(teamID).\(component).xpc" }
}


/// Daemon -> root component (network filter, sensor). The request carries the
/// console's signed envelope, which the root component verifies itself.
@objc public protocol HachimanPrivilegedXPC {
    func perform(_ request: Data, reply: @escaping @Sendable (Data) -> Void)
    /// Read-only local telemetry (e.g. "persistence"). Never acts; daemon-only like perform.
    func snapshot(_ kind: String, reply: @escaping @Sendable (Data) -> Void)
    /// The console's signed device policy, verified by the component itself (network filter).
    func applyConfig(_ request: Data, reply: @escaping @Sendable (Data) -> Void)
}
