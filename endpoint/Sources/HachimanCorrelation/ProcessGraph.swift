import Foundation
import HachimanDomain

/// Process instance identity: boot + PID + audit-token pidversion. A PID alone
/// is never identity (REQ-EPT-026).
public struct ProcessKey: Sendable, Hashable, Codable {
    public let bootID: String
    public let pid: Int32
    public let pidVersion: Int32
    public init(bootID: String, pid: Int32, pidVersion: Int32) {
        self.bootID = bootID
        self.pid = pid
        self.pidVersion = pidVersion
    }
    public var instanceID: String { "\(bootID):\(pid):\(pidVersion)" }
}

public struct ExecutableInfo: Sendable, Equatable {
    public let path: String
    public let signingID: String?
    public let teamID: String?
    public let isPlatformBinary: Bool
    public let cdhash: String?
    public let sha256: String?
    public init(path: String, signingID: String?, teamID: String?, isPlatformBinary: Bool, cdhash: String?, sha256: String?) {
        self.path = path
        self.signingID = signingID
        self.teamID = teamID
        self.isPlatformBinary = isPlatformBinary
        self.cdhash = cdhash
        self.sha256 = sha256
    }
}

/// Mirrors HachimanRules.Ancestry so correlation stays independent of rules.
public struct Ancestry: Sendable, Equatable {
    public let chain: [JSONValue]
    public let complete: Bool
    public init(chain: [JSONValue], complete: Bool) {
        self.chain = chain
        self.complete = complete
    }
}

/// Bounded process graph. Owned by the daemon's correlation actor (REQ-EPT-001).
public struct ProcessGraph: Sendable {
    struct Node: Sendable {
        var parent: ProcessKey?
        var exec: ExecutableInfo
        var rootOfTrust: Bool
        var exited: Bool
        var lastTouched: Int64
    }
    public struct Stats: Sendable, Equatable { public var evicted = 0 }

    let capacity: Int
    var nodes: [ProcessKey: Node] = [:]
    public private(set) var stats = Stats()

    public init(capacity: Int) { self.capacity = max(2, capacity) }

    public var count: Int { nodes.count }

    /// `rootOfTrust` marks a node whose ancestry is complete by definition (launchd, pid 1).
    public mutating func observeExec(_ k: ProcessKey, parent: ProcessKey?, exec: ExecutableInfo, atMicros: Int64, rootOfTrust: Bool = false) {
        if nodes[k] == nil, nodes.count >= capacity { evict() }
        nodes[k] = Node(parent: parent, exec: exec, rootOfTrust: rootOfTrust, exited: false, lastTouched: atMicros)
    }

    public mutating func observeExit(_ k: ProcessKey, atMicros: Int64) {
        nodes[k]?.exited = true
        nodes[k]?.lastTouched = atMicros
    }

    public mutating func updateHashes(_ k: ProcessKey, sha256: String) {
        guard var n = nodes[k] else { return }
        n.exec = ExecutableInfo(path: n.exec.path, signingID: n.exec.signingID, teamID: n.exec.teamID, isPlatformBinary: n.exec.isPlatformBinary, cdhash: n.exec.cdhash, sha256: sha256)
        nodes[k] = n
    }

    mutating func evict() {
        // Exited first, then least recently touched; never the root of trust.
        let victim =
            nodes.filter { $0.value.exited && !$0.value.rootOfTrust }.min { $0.value.lastTouched < $1.value.lastTouched }?.key
            ?? nodes.filter { !$0.value.rootOfTrust }.min { $0.value.lastTouched < $1.value.lastTouched }?.key
        if let victim {
            nodes.removeValue(forKey: victim)
            stats.evicted += 1
        }
    }

    public static func json(_ e: ExecutableInfo, _ k: ProcessKey) -> JSONValue {
        var o: [String: JSONValue] = [
            "instance_id": .string(k.instanceID), "pid": .int(Int64(k.pid)), "pid_version": .int(Int64(k.pidVersion)),
            "executable_path": .string(e.path), "is_platform_binary": .bool(e.isPlatformBinary),
        ]
        if let b = Text.basename(e.path) { o["executable_basename"] = .string(b) }
        if let s = e.signingID { o["signing_id"] = .string(s) }
        if let t = e.teamID { o["team_id"] = .string(t) }
        if let c = e.cdhash { o["cdhash"] = .string(c) }
        if let h = e.sha256 { o["sha256"] = .string(h) }
        return .object(o)
    }

    /// Nearest parent first. `complete` only if the walk reached a root of trust
    /// within the depth bound with no missing, evicted or cyclic link.
    public func ancestry(of k: ProcessKey, maxDepth: Int) -> Ancestry {
        guard let start = nodes[k] else { return Ancestry(chain: [], complete: false) }
        var chain: [JSONValue] = []
        var seen: Set<ProcessKey> = [k]
        var cur = start
        while chain.count < maxDepth {
            if cur.rootOfTrust { return Ancestry(chain: chain, complete: true) }
            guard let pk = cur.parent, !seen.contains(pk), let p = nodes[pk] else { return Ancestry(chain: chain, complete: false) }
            seen.insert(pk)
            chain.append(Self.json(p.exec, pk))
            cur = p
        }
        return Ancestry(chain: chain, complete: cur.rootOfTrust && chain.count <= maxDepth && cur.parent == nil)
    }
}

/// Versioned interpreter+script identity mapping (REQ-EPT-025 tool_family).
/// It needs both an interpreter and an allowlisted script identity; an
/// executable name alone never qualifies.
public struct ToolFamilyMapper: Sendable {
    public enum Family: String, Sendable { case npm, pip, brew }
    public let version = 1
    public init() {}

    public func family(executablePath: String, scriptPath: String?) -> Family? {
        guard let script = scriptPath, let interp = Text.basename(executablePath) else { return nil }
        let isNode = interp == "node"
        let isPython = interp.hasPrefix("python")
        let isShell = ["bash", "sh", "zsh"].contains(interp)
        if isNode, script.hasSuffix("/npm/bin/npm-cli.js") || script.hasSuffix("/npm/bin/npx-cli.js") { return .npm }
        if isPython, let b = Text.basename(script), ["pip", "pip3"].contains(b) || b.hasPrefix("pip3.") { return .pip }
        if isShell, script.hasSuffix("/Library/Homebrew/brew.sh") { return .brew }
        return nil
    }
}

public struct AgentIdentity: Sendable, Equatable {
    public let name: String
    public let signingID: String
    public let teamID: String
    public init(name: String, signingID: String, teamID: String) {
        self.name = name
        self.signingID = signingID
        self.teamID = teamID
    }
}

public struct Attribution: Sendable, Equatable {
    public let agent: String
    public let confidence: Confidence
    public let source: String
}

/// Configured AI-agent identities. Attribution needs a verified signing ID and
/// team ID match in the ancestry; it is a label, not a claim of malicious intent.
public struct AgentIdentities: Sendable {
    let identities: [AgentIdentity]
    public init(_ identities: [AgentIdentity]) { self.identities = identities }

    public func attribute(_ a: Ancestry) -> Attribution? {
        for node in a.chain {
            guard let sid = node["signing_id"]?.stringValue, let tid = node["team_id"]?.stringValue else { continue }
            if let hit = identities.first(where: { $0.signingID == sid && $0.teamID == tid }) {
                return Attribution(agent: hit.name, confidence: .high, source: "verified_signing_identity_in_ancestry")
            }
        }
        return nil
    }
}
