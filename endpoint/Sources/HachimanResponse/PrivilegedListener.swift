import Darwin
import Foundation
import HachimanDomain
import HachimanIPC

/// Mach-service listener for a root component. Only the daemon (pinned by code
/// signature) may connect, and requests run one at a time.
public final class PrivilegedListener: NSObject, NSXPCListenerDelegate, HachimanPrivilegedXPC, @unchecked Sendable {
    let listener: NSXPCListener
    let requirement: String
    let handler: PrivilegedRequestHandler
    let snapshots: [String: @Sendable () -> JSONValue]
    let configHandler: PrivilegedConfigHandler?
    let queue = DispatchQueue(label: "uk.co.avltree9798.hachiman.privileged", qos: .userInitiated)
    let snapshotQueue = DispatchQueue(label: "uk.co.avltree9798.hachiman.snapshot", qos: .utility)

    public init(machServiceName: String, daemonRequirement: String, handler: PrivilegedRequestHandler,
                snapshots: [String: @Sendable () -> JSONValue] = [:], configHandler: PrivilegedConfigHandler? = nil) {
        self.configHandler = configHandler
        listener = NSXPCListener(machServiceName: machServiceName)
        requirement = daemonRequirement
        self.handler = handler
        self.snapshots = snapshots
        super.init()
        listener.delegate = self
    }

    public func resume() { listener.resume() }

    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        guard !requirement.isEmpty else { return false }  // no pinned daemon identity: refuse everyone
        c.setCodeSigningRequirement(requirement)
        c.exportedInterface = NSXPCInterface(with: HachimanPrivilegedXPC.self)
        c.exportedObject = self
        c.resume()
        return true
    }

    public func perform(_ request: Data, reply: @escaping @Sendable (Data) -> Void) {
        let h = handler
        queue.async { reply(h.handle(request)) }
    }

    public func applyConfig(_ request: Data, reply: @escaping @Sendable (Data) -> Void) {
        guard let h = configHandler else { return reply(JSONValue.object(["status": "rejected", "detail": "not_supported"]).canonicalData()) }
        queue.async { reply(h.handle(request)) }
    }

    public func snapshot(_ kind: String, reply: @escaping @Sendable (Data) -> Void) {
        guard let make = snapshots[kind] else { return reply(JSONValue.object(["error": "unknown_snapshot"]).canonicalData()) }
        snapshotQueue.async { reply(JSONValue.object(["kind": .string(kind), "data": make()]).canonicalData()) }
    }
}

/// Creates (or validates) a root-only state directory: a real directory owned by
/// this process's user with no group/other access. Never follows symlinks.
public enum PrivateDirectory {
    public static func ensure(_ path: String) throws -> URL {
        var st = stat()
        if lstat(path, &st) != 0 {
            guard mkdir(path, 0o700) == 0 || errno == EEXIST, lstat(path, &st) == 0 else { throw ResponseFailure.ioError }
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == geteuid() else { throw ResponseFailure.ioError }
        if (st.st_mode & 0o077) != 0 { guard chmod(path, 0o700) == 0 else { throw ResponseFailure.ioError } }
        return URL(fileURLWithPath: path, isDirectory: true)
    }
}
