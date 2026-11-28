import Darwin
import Foundation
import HachimanIPC

/// Mach-service listener for a root component. Only the daemon (pinned by code
/// signature) may connect, and requests run one at a time.
public final class PrivilegedListener: NSObject, NSXPCListenerDelegate, HachimanPrivilegedXPC, @unchecked Sendable {
    let listener: NSXPCListener
    let requirement: String
    let handler: PrivilegedRequestHandler
    let queue = DispatchQueue(label: "uk.co.avltree9798.hachiman.privileged", qos: .userInitiated)

    public init(machServiceName: String, daemonRequirement: String, handler: PrivilegedRequestHandler) {
        listener = NSXPCListener(machServiceName: machServiceName)
        requirement = daemonRequirement
        self.handler = handler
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
