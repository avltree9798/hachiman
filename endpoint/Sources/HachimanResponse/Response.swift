import CryptoKit
import Darwin
import Foundation
import HachimanActions
import HachimanDomain

/// Why a root-side response refused or failed. Raw values are reported to the console.
public enum ResponseFailure: String, Error, Sendable, Equatable {
    case processNotFound = "process_not_found"
    case processMismatch = "process_mismatch"
    case protectedProcess = "protected_process"
    case killFailed = "kill_failed"
    case notFound = "file_not_found"
    case notARegularFile = "not_a_regular_file"
    case protectedPath = "protected_path"
    case hashMismatch = "hash_mismatch"
    case changedDuringQuarantine = "file_changed_during_quarantine"
    case ioError = "io_error"
    case trustMissing = "trust_missing"
    case trustMismatch = "trust_mismatch"
    case notOptedIn = "shell_not_enabled_on_device"
    case sessionBusy = "shell_session_busy"
    case updateNotNewer = "update_not_newer"
    case updateDownloadFailed = "update_download_failed"
    case updateDigestMismatch = "update_digest_mismatch"
    case updateBadArchive = "update_bad_archive"
    case updateSignatureInvalid = "update_signature_invalid"
    case updateVersionMismatch = "update_version_mismatch"
    case updateRulesMismatch = "update_rules_mismatch"
    case updateInstallFailed = "update_install_failed"
}

// MARK: - Processes

/// Kills exactly one process instance: the PID plus its start time must match,
/// so a recycled PID is never hit. Hachiman's own components, launchd and the
/// caller are never targets.
public struct ProcessResponder: Sendable {
    public static let defaultProtectedPrefixes = [
        "/Library/Application Support/Hachiman/", "/Applications/Hachiman.app/", "/Library/SystemExtensions/",
    ]
    let protectedPathPrefixes: [String]

    public init(protectedPathPrefixes: [String] = Self.defaultProtectedPrefixes) {
        self.protectedPathPrefixes = protectedPathPrefixes
    }

    public static func startTimeMicros(pid: pid_t) -> Int64? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return Int64(info.pbi_start_tvsec) * 1_000_000 + Int64(info.pbi_start_tvusec)
    }

    public static func executablePath(pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        guard n > 0 else { return nil }
        return String(decoding: buf.prefix(Int(n)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    public func kill(pid: pid_t, expectedStartMicros: Int64) throws {
        guard pid > 1, pid != getpid(), pid != getppid() else { throw ResponseFailure.protectedProcess }
        guard let start = Self.startTimeMicros(pid: pid) else { throw ResponseFailure.processNotFound }
        guard start == expectedStartMicros else { throw ResponseFailure.processMismatch }
        if let path = Self.executablePath(pid: pid), protectedPathPrefixes.contains(where: { path.hasPrefix($0) }) {
            throw ResponseFailure.protectedProcess
        }
        // Re-check identity immediately before signalling to keep the PID-reuse window minimal.
        guard Self.startTimeMicros(pid: pid) == expectedStartMicros else { throw ResponseFailure.processMismatch }
        guard Darwin.kill(pid, SIGKILL) == 0 else { throw errno == ESRCH ? ResponseFailure.processNotFound : ResponseFailure.killFailed }
    }
}

// MARK: - Files

public struct QuarantineRecord: Sendable, Equatable {
    public let storedName: String
    public let originalPath: String
    public let sha256: String
    public let sizeBytes: Int64
}

/// Moves a file into a root-only vault, but only if it is a regular file (no
/// symlinks) whose SHA-256 matches, and only if the path still refers to the
/// same file it hashed. The stored copy is owner-read-only and never executable.
public struct FileQuarantine: Sendable {
    let vault: URL
    let beforeMove: (@Sendable (String) -> Void)?

    public init(vault: URL, beforeMove: (@Sendable (String) -> Void)? = nil) {
        self.vault = vault
        self.beforeMove = beforeMove
    }

    public func quarantine(path: String, sha256 expected: String, commandID: String) throws -> QuarantineRecord {
        guard ActionValidation.isSafeQuarantinePath(path) else { throw ResponseFailure.protectedPath }
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else {
            switch errno {
            case ENOENT, ENOTDIR: throw ResponseFailure.notFound
            case ELOOP: throw ResponseFailure.notARegularFile  // a symlink
            default: throw ResponseFailure.ioError
            }
        }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0 else { throw ResponseFailure.ioError }
        guard (st.st_mode & S_IFMT) == S_IFREG else { throw ResponseFailure.notARegularFile }
        guard try Self.hash(fd) == expected else { throw ResponseFailure.hashMismatch }

        try ensureVault()
        let name = "\(expected)-\(UUID().uuidString.lowercased())"
        let dest = vault.appending(path: name).path
        beforeMove?(path)
        // The path must still name the file we hashed (same device and inode).
        guard Self.sameFile(path, st) else { throw ResponseFailure.changedDuringQuarantine }
        if rename(path, dest) != 0 {
            guard errno == EXDEV else { throw ResponseFailure.ioError }
            try copyAcrossVolumes(fd: fd, to: dest)
            guard Self.sameFile(path, st), unlink(path) == 0 else {
                unlink(dest)
                throw ResponseFailure.changedDuringQuarantine
            }
        } else if !Self.sameFile(dest, st) {
            // Lost a race between the check and the rename: put it back and refuse.
            rename(dest, path)
            throw ResponseFailure.changedDuringQuarantine
        }
        fchmod(fd, 0o400)
        chmod(dest, 0o400)
        let record = QuarantineRecord(storedName: name, originalPath: path, sha256: expected, sizeBytes: Int64(st.st_size))
        let meta: [String: Any] = [
            "original_path": path, "sha256": expected, "size": st.st_size, "command_id": commandID,
            "quarantined_at": ISO8601DateFormatter().string(from: Date()), "owner_uid": st.st_uid,
        ]
        let data = try JSONSerialization.data(withJSONObject: meta, options: [.sortedKeys])
        try PrivateFile.write(data, to: vault.appending(path: name + ".json").path, mode: 0o400)
        return record
    }

    func ensureVault() throws {
        var st = stat()
        if lstat(vault.path, &st) != 0 {
            guard mkdir(vault.path, 0o700) == 0 || errno == EEXIST else { throw ResponseFailure.ioError }
            guard lstat(vault.path, &st) == 0 else { throw ResponseFailure.ioError }
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == geteuid(), (st.st_mode & 0o077) == 0 || chmod(vault.path, 0o700) == 0 else {
            throw ResponseFailure.ioError
        }
    }

    static func sameFile(_ path: String, _ st: stat) -> Bool {
        var now = stat()
        return lstat(path, &now) == 0 && now.st_dev == st.st_dev && now.st_ino == st.st_ino
    }

    public static func hash(_ fd: Int32) throws -> String {
        guard lseek(fd, 0, SEEK_SET) == 0 else { throw ResponseFailure.ioError }
        var hasher = SHA256()
        var buf = [UInt8](repeating: 0, count: 1 << 16)
        while true {
            let n = read(fd, &buf, buf.count)
            if n == 0 { break }
            guard n > 0 else {
                if errno == EINTR { continue }
                throw ResponseFailure.ioError
            }
            hasher.update(data: buf[0..<n])
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    func copyAcrossVolumes(fd: Int32, to dest: String) throws {
        guard lseek(fd, 0, SEEK_SET) == 0 else { throw ResponseFailure.ioError }
        let out = open(dest, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o400)
        guard out >= 0 else { throw ResponseFailure.ioError }
        defer { close(out) }
        var buf = [UInt8](repeating: 0, count: 1 << 16)
        while true {
            let n = read(fd, &buf, buf.count)
            if n == 0 { break }
            guard n > 0, write(out, buf, n) == n else {
                unlink(dest)
                throw ResponseFailure.ioError
            }
        }
        guard fsync(out) == 0 else { throw ResponseFailure.ioError }
    }
}

// MARK: - Network isolation

public struct FlowFacts: Sendable, CustomStringConvertible {
    public let remoteHost: String?
    public let remoteAddress: String?
    public let remotePort: Int
    public let isUDP: Bool

    public init(remoteHost: String?, remoteAddress: String?, remotePort: Int, isUDP: Bool) {
        self.remoteHost = remoteHost
        self.remoteAddress = remoteAddress
        self.remotePort = remotePort
        self.isUDP = isUDP
    }
    public var description: String { "\(remoteHost ?? "-")/\(remoteAddress ?? "-"):\(remotePort)\(isUDP ? "/udp" : "")" }
}

public struct IsolationState: Codable, Sendable, Equatable {
    public var isolated: Bool
    public var consoleHost: String?
    public var allowedAddresses: [String]
    public var commandID: String?
    public var sinceMicros: Int64

    public init(isolated: Bool, consoleHost: String?, allowedAddresses: [String], commandID: String?, sinceMicros: Int64) {
        self.isolated = isolated
        self.consoleHost = consoleHost
        self.allowedAddresses = allowedAddresses
        self.commandID = commandID
        self.sinceMicros = sinceMicros
    }
    public static let open = IsolationState(isolated: false, consoleHost: nil, allowedAddresses: [], commandID: nil, sinceMicros: 0)
}

/// While isolated, only the console (HTTPS), DNS, DHCP and loopback are allowed.
public enum IsolationPolicy {
    static func normalise(_ host: String) -> String {
        var h = host.lowercased()
        while h.hasSuffix(".") { h.removeLast() }
        return h
    }

    static func isLoopback(_ address: String) -> Bool { address.hasPrefix("127.") || address == "::1" }

    public static func allows(_ f: FlowFacts, _ s: IsolationState) -> Bool {
        guard s.isolated else { return true }
        if let a = f.remoteAddress, isLoopback(a) { return true }
        if f.isUDP && (f.remotePort == 53 || f.remotePort == 67 || f.remotePort == 68) { return true }
        guard f.remotePort == 443, let console = s.consoleHost.map(normalise) else { return false }
        if let h = f.remoteHost, normalise(h) == console { return true }
        if let a = f.remoteAddress, s.allowedAddresses.contains(a) { return true }
        return false
    }
}

/// Persisted isolation state (root-owned). Survives reboots. A corrupt file
/// keeps the Mac isolated (fail closed) while leaving the console reachable,
/// so a signed release can still arrive.
public struct IsolationStateStore: Sendable {
    let path: String
    public init(path: String) { self.path = path }

    public func load(fallbackConsoleHost: String?) throws -> IsolationState {
        guard FileManager.default.fileExists(atPath: path) else { return .open }
        guard let data = FileManager.default.contents(atPath: path), let s = try? JSONDecoder().decode(IsolationState.self, from: data) else {
            return IsolationState(isolated: true, consoleHost: fallbackConsoleHost, allowedAddresses: [], commandID: nil, sinceMicros: 0)
        }
        return s
    }

    public func save(_ s: IsolationState) throws {
        try PrivateFile.write(JSONEncoder().encode(s), to: path, mode: 0o600)
    }
}

// MARK: - Trust and replay for root components

/// What root components trust: the action key (pinned once), this device and the console.
public struct RootTrust: Codable, Sendable, Equatable {
    public let pin: PinnedActionKey
    public let deviceID: String
    public let consoleHost: String

    public init(pin: PinnedActionKey, deviceID: String, consoleHost: String) {
        self.pin = pin
        self.deviceID = deviceID
        self.consoleHost = consoleHost
    }
}

/// Root-owned trust file. The first value is pinned; anything different is
/// refused until an administrator resets it locally.
public struct RootTrustStore: Sendable {
    let path: String
    public init(path: String) { self.path = path }

    public func load() throws -> RootTrust? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        guard let t = try? JSONDecoder().decode(RootTrust.self, from: data) else { throw ResponseFailure.trustMismatch }
        return t
    }

    @discardableResult
    public func pinIfAbsent(_ proposed: RootTrust) throws -> RootTrust {
        if let existing = try load() {
            guard existing == proposed else { throw ResponseFailure.trustMismatch }
            return existing
        }
        try PrivateFile.write(JSONEncoder().encode(proposed), to: path, mode: 0o600)
        return proposed
    }
}

/// Single-use command IDs for root components, kept a day past expiry.
public final class ReplayLedger: @unchecked Sendable {
    let path: String
    let lock = NSLock()
    static let retentionMicros: Int64 = 86_400 * 1_000_000

    public init(path: String) { self.path = path }

    func entries(nowMicros: Int64) -> [String: Int64] {
        let raw = FileManager.default.contents(atPath: path).flatMap { try? JSONDecoder().decode([String: Int64].self, from: $0) } ?? [:]
        return raw.filter { $0.value >= nowMicros - Self.retentionMicros }
    }

    public func seen(_ id: String, nowMicros: Int64) throws -> Bool {
        lock.withLock { entries(nowMicros: nowMicros)[id] != nil }
    }

    public func claim(_ id: String, notAfterMicros: Int64, nowMicros: Int64) throws -> Bool {
        try lock.withLock {
            var e = entries(nowMicros: nowMicros)
            guard e[id] == nil else { return false }
            e[id] = notAfterMicros
            try PrivateFile.write(JSONEncoder().encode(e), to: path, mode: 0o600)
            return true
        }
    }
}

/// The only way a root component accepts a command: full signature and context
/// verification against its own root-owned trust, then a single-use claim.
public struct PrivilegedGate: Sendable {
    let trust: RootTrustStore
    let ledger: ReplayLedger

    public init(trust: RootTrustStore, ledger: ReplayLedger) {
        self.trust = trust
        self.ledger = ledger
    }

    public func admit(envelope: Data, proposedTrust: RootTrust?, nowMicros: Int64) throws -> VerifiedCommand {
        let t: RootTrust
        if let existing = try trust.load() {
            t = existing
        } else if let proposedTrust {
            t = try trust.pinIfAbsent(proposedTrust)
        } else {
            throw ResponseFailure.trustMissing
        }
        if let proposedTrust, proposedTrust != t { throw ResponseFailure.trustMismatch }
        let cmd = try CommandVerifier(pin: t.pin, deviceID: t.deviceID)
            .verify(envelope: envelope, nowMicros: nowMicros, seen: { (try? self.ledger.seen($0, nowMicros: nowMicros)) ?? true })
        guard try ledger.claim(cmd.id, notAfterMicros: cmd.notAfterMicros, nowMicros: nowMicros) else { throw CommandRejection.replayed }
        return cmd
    }
}

enum PrivateFile {
    /// Atomic owner-only write: temp file in the same directory, then rename.
    static func write(_ data: Data, to path: String, mode: mode_t) throws {
        let tmp = path + ".tmp-\(UUID().uuidString)"
        let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)
        guard fd >= 0 else { throw ResponseFailure.ioError }
        let ok = data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) == $0.count } && fsync(fd) == 0
        close(fd)
        guard ok, rename(tmp, path) == 0 else {
            unlink(tmp)
            throw ResponseFailure.ioError
        }
    }
}

// MARK: - Root-side request handling

public struct PrivilegedResult: Sendable {
    public let detail: String
    public let output: JSONValue?
    public init(_ detail: String, output: JSONValue? = nil) {
        self.detail = detail
        self.output = output
    }
}

/// The request a root component receives from the daemon: the console's signed
/// envelope (verified again here) and the trust the daemon proposes (pinned only
/// if this component has none yet; never replaces an existing pin).
public struct PrivilegedRequestHandler: Sendable {
    /// network: the Network Extension filter. responder: hachiman-responder (root helper).
    public enum Component: Sendable { case network, responder }
    public static let maxRequestBytes = 96 * 1024

    let component: Component
    let gate: PrivilegedGate
    let now: @Sendable () -> Int64
    let perform: @Sendable (VerifiedCommand) throws -> PrivilegedResult

    public init(component: Component, gate: PrivilegedGate, now: @escaping @Sendable () -> Int64,
                perform: @escaping @Sendable (VerifiedCommand) throws -> PrivilegedResult) {
        self.component = component
        self.gate = gate
        self.now = now
        self.perform = perform
    }

    func owns(_ a: ResponseAction) -> Bool {
        switch (component, a) {
        case (.network, .isolate), (.network, .release),
             (.responder, .killProcess), (.responder, .quarantineFile), (.responder, .shellOpen), (.responder, .collectProcesses),
             (.responder, .containExecutable), (.responder, .hunt), (.responder, .updateAgent),
             (.responder, .removePersistence), (.responder, .killProcessTree), (.responder, .collectForensics): true
        default: false
        }
    }

    public func handle(_ request: Data) -> Data {
        func reply(_ status: String, _ detail: String, _ output: JSONValue? = nil) -> Data {
            var o: [String: JSONValue] = ["status": .string(status), "detail": .string(String(detail.prefix(256)))]
            if let output { o["output"] = output }
            return JSONValue.object(o).canonicalData()
        }
        guard request.count <= Self.maxRequestBytes,
            let o = (try? JSONSerialization.jsonObject(with: request)) as? [String: Any], Set(o.keys) == ["envelope", "trust"],
            let envObj = o["envelope"] as? [String: Any], let trustObj = o["trust"] as? [String: Any],
            let env = try? JSONSerialization.data(withJSONObject: envObj, options: [.sortedKeys]),
            let trustData = try? JSONSerialization.data(withJSONObject: trustObj),
            let proposed = try? JSONDecoder().decode(RootTrust.self, from: trustData)
        else { return reply("rejected", "malformed") }
        let cmd: VerifiedCommand
        do {
            cmd = try gate.admit(envelope: env, proposedTrust: proposed, nowMicros: now())
        } catch let r as CommandRejection {
            return reply("rejected", r.rawValue)
        } catch let f as ResponseFailure {
            return reply("rejected", f.rawValue)
        } catch {
            return reply("rejected", "internal_error")
        }
        guard owns(cmd.action) else { return reply("rejected", "wrong_component") }
        do {
            let r = try perform(cmd)
            return reply("succeeded", r.detail, r.output)
        } catch let f as ResponseFailure {
            return reply("failed", f.rawValue)
        } catch {
            return reply("failed", "internal_error")
        }
    }
}

// MARK: - Signed policy for root components

/// Applies the console's signed device policy inside a root component (the network
/// filter's blocklist). Same trust rules as commands: verified against this
/// component's own pinned key, never older than the last applied (persisted).
public struct PrivilegedConfigHandler: Sendable {
    let trust: RootTrustStore
    let statePath: String
    let now: @Sendable () -> Int64
    let apply: @Sendable (VerifiedConfig) throws -> Void

    public init(trust: RootTrustStore, statePath: String, now: @escaping @Sendable () -> Int64, apply: @escaping @Sendable (VerifiedConfig) throws -> Void) {
        self.trust = trust
        self.statePath = statePath
        self.now = now
        self.apply = apply
    }

    func lastApplied() -> Int64? {
        FileManager.default.contents(atPath: statePath).flatMap { try? JSONDecoder().decode([String: Int64].self, from: $0) }?["issued_at"]
    }

    public func handle(_ request: Data) -> Data {
        func reply(_ status: String, _ detail: String) -> Data {
            JSONValue.object(["status": .string(status), "detail": .string(detail)]).canonicalData()
        }
        guard request.count <= PrivilegedRequestHandler.maxRequestBytes,
            let o = (try? JSONSerialization.jsonObject(with: request)) as? [String: Any], Set(o.keys) == ["envelope", "trust"],
            let envObj = o["envelope"] as? [String: Any], let trustObj = o["trust"] as? [String: Any],
            let env = try? JSONSerialization.data(withJSONObject: envObj, options: [.sortedKeys]),
            let proposed = (try? JSONSerialization.data(withJSONObject: trustObj)).flatMap({ try? JSONDecoder().decode(RootTrust.self, from: $0) })
        else { return reply("rejected", "malformed") }
        do {
            let t = try trust.load() ?? trust.pinIfAbsent(proposed)
            guard t == proposed else { return reply("rejected", ResponseFailure.trustMismatch.rawValue) }
            let cfg = try ConfigVerifier(pin: t.pin, deviceID: t.deviceID).verify(envelope: env, nowMicros: now(), lastAppliedIssuedAt: lastApplied())
            try apply(cfg)
            try PrivateFile.write(JSONEncoder().encode(["issued_at": cfg.issuedAtMicros]), to: statePath, mode: 0o600)
            return reply("succeeded", "policy \(cfg.label) applied")
        } catch let r as CommandRejection {
            return reply("rejected", r.rawValue)
        } catch let f as ResponseFailure {
            return reply("rejected", f.rawValue)
        } catch {
            return reply("failed", "internal_error")
        }
    }
}
