import Darwin
import Foundation
import HachimanDomain
import SQLite3

// MARK: - Remove a login item (launchd persistence)

/// Stops a launch agent/daemon and moves its plist into the quarantine vault (restorable).
/// Only plists directly inside the launchd folders are accepted; the file must still have
/// the SHA-256 the console saw; Apple's and Hachiman's own jobs are never touched.
public struct PersistenceRemoval: Sendable {
    public static let refusedLabelPrefixes = ["com.apple.", "uk.co.avltree9798.hachiman."]
    let vault: FileQuarantine
    let roots: [(String, String)]
    let launchctl: @Sendable ([String]) -> Int32

    public init(vault: FileQuarantine, roots: [(String, String)] = PersistenceInventory.defaultRoots(),
                launchctl: @escaping @Sendable ([String]) -> Int32 = PersistenceRemoval.runLaunchctl) {
        self.vault = vault
        self.roots = roots
        self.launchctl = launchctl
    }

    public static let runLaunchctl: @Sendable ([String]) -> Int32 = { args in
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return -1 }
        p.waitUntilExit()
        return p.terminationStatus
    }

    /// Returns the launchd domain targets to stop (system, or each GUI session for agents).
    func domains(type: String, dir: String) -> [String] {
        switch type {
        case "launch_daemon": return ["system"]
        case "user_launch_agent":
            var st = stat()
            return lstat(dir, &st) == 0 ? ["gui/\(st.st_uid)"] : []
        default:  // /Library/LaunchAgents: loaded into every logged-in user's session
            return Self.consoleUIDs().map { "gui/\($0)" }
        }
    }

    static func consoleUIDs() -> [uid_t] {
        var uids = Set<uid_t>()
        setutxent()
        while let e = getutxent() {
            guard e.pointee.ut_type == USER_PROCESS else { continue }
            let name = withUnsafePointer(to: e.pointee.ut_user) { $0.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) } }
            if let pw = getpwnam(name) { uids.insert(pw.pointee.pw_uid) }
        }
        endutxent()
        return uids.sorted()
    }

    public func remove(plistPath: String, sha256: String, commandID: String) throws -> String {
        let dir = (plistPath as NSString).deletingLastPathComponent
        guard plistPath.hasSuffix(".plist"), !plistPath.contains("/../"), let root = roots.first(where: { $0.0 == dir }) else {
            throw ResponseFailure.protectedPath
        }
        guard let data = PersistenceInventory.readRegularFile(plistPath) else { throw ResponseFailure.notFound }
        guard PersistenceInventory.sha256(data) == sha256 else { throw ResponseFailure.hashMismatch }
        let plist = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
        let label = plist?["Label"] as? String
        if let label, Self.refusedLabelPrefixes.contains(where: { label.hasPrefix($0) }) { throw ResponseFailure.protectedPath }
        var stopped: [String] = []
        if let label, label.utf8.count <= 256, !label.contains("/") {
            for d in domains(type: root.1, dir: dir) where launchctl(["bootout", "\(d)/\(label)"]) == 0 { stopped.append(d) }
        }
        // Quarantine re-checks the hash on the open file, refuses symlinks and races.
        let rec = try vault.quarantine(path: plistPath, sha256: sha256, commandID: commandID)
        let what = label ?? (plistPath as NSString).lastPathComponent
        return "removed \(what) (stopped in \(stopped.isEmpty ? "no running session" : stopped.joined(separator: ", ")); plist quarantined as \(rec.storedName))"
    }
}

// MARK: - Kill a process tree

public enum ProcessTree {
    struct Node { let pid: pid_t; let ppid: pid_t; let start: Int64 }

    static func snapshot() -> [Node] {
        let count = proc_listallpids(nil, 0)
        var pids = [pid_t](repeating: 0, count: Int(max(count, 0)) + 64)
        let n = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
        var out: [Node] = []
        for pid in pids.prefix(max(0, n)) where pid > 0 {
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { continue }
            out.append(Node(pid: pid, ppid: pid_t(info.pbi_ppid), start: Int64(info.pbi_start_tvsec) * 1_000_000 + Int64(info.pbi_start_tvusec)))
        }
        return out
    }

    /// Descendants of `root`, deepest first (children are killed before parents so none get re-parented and missed).
    /// A child must have started after its parent, which rules out PID reuse in the chain.
    static func descendants(of root: Node, in nodes: [Node], limit: Int = 500) -> [Node] {
        var children: [pid_t: [Node]] = [:]
        for n in nodes { children[n.ppid, default: []].append(n) }
        var order: [Node] = []
        var queue = [root]
        while let cur = queue.first, order.count < limit {
            queue.removeFirst()
            for c in children[cur.pid] ?? [] where c.pid != cur.pid && c.start >= cur.start {
                order.append(c)
                queue.append(c)
            }
        }
        return order.reversed()
    }

    /// Kills the process (pid + start time must match) and everything it started.
    /// The root goes first, so it can't start anything new (or exit on its own once its
    /// children die); the descendants were captured beforehand by PID + start time, so
    /// they're still found after launchd adopts them.
    public static func kill(pid: pid_t, startMicros: Int64, responder: ProcessResponder = ProcessResponder()) throws -> (killed: Int, skipped: Int) {
        let nodes = snapshot()
        guard let root = nodes.first(where: { $0.pid == pid }) else { throw ResponseFailure.processNotFound }
        guard root.start == startMicros else { throw ResponseFailure.processMismatch }
        let tree = descendants(of: root, in: nodes)
        try responder.kill(pid: pid, expectedStartMicros: startMicros)
        var killed = 1, skipped = 0
        for n in tree {
            do { try responder.kill(pid: n.pid, expectedStartMicros: n.start); killed += 1 } catch { skipped += 1 }  // exited, or protected
        }
        return (killed, skipped)
    }
}

// MARK: - Forensic triage bundle

/// A bounded, read-only snapshot for an investigation: login items, recent downloads
/// (name, size, time, hash, where macOS recorded it came from) and the Gatekeeper
/// quarantine history of the last 7 days. Only origin hostnames are kept, never full URLs.
/// No file contents, no browsing history.
public enum Forensics {
    public static let windowSeconds: TimeInterval = 7 * 86_400
    static let maxDownloads = 100
    static let maxEvents = 200
    static let maxHashBytes: off_t = 100 << 20
    static let maxBytes = 200 * 1024

    public static func collect(usersRoot: String = "/Users", now: Date = Date()) -> JSONValue {
        let since = now.addingTimeInterval(-windowSeconds)
        var users: [JSONValue] = []
        let names = ((try? FileManager.default.contentsOfDirectory(atPath: usersRoot)) ?? []).filter { !$0.hasPrefix(".") && $0 != "Shared" }.sorted()
        for u in names.prefix(20) {
            let home = usersRoot + "/" + u
            var o: [String: JSONValue] = ["user": .string(u)]
            o["downloads"] = downloads(home + "/Downloads", since: since)
            o["quarantine_events"] = quarantineEvents(home + "/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2", since: since)
            users.append(.object(o))
        }
        let persistence = (try? PersistenceInventory.encode(PersistenceInventory.collect())) ?? .null
        var out: [String: JSONValue] = [
            "captured_at": .string(UTCTimestamp.format(micros: UTCTimestamp.micros(now))),
            "window_days": 7, "boot_time": bootTime().map { .string(UTCTimestamp.format(micros: UTCTimestamp.micros($0))) } ?? .null,
            "users": .array(users), "persistence": persistence, "truncated": false,
        ]
        // Fit the console's result limit: drop the largest part first (login items are also their own action).
        if JSONValue.object(out).canonicalData().count > maxBytes { out["persistence"] = "omitted_size"; out["truncated"] = true }
        if JSONValue.object(out).canonicalData().count > maxBytes { out["users"] = .array(users.prefix(3).map { $0 }); out["truncated"] = true }
        if JSONValue.object(out).canonicalData().count > maxBytes { out["users"] = "omitted_size" }
        return .object(out)
    }

    static func host(_ s: String?) -> JSONValue {
        guard let s, let h = URLComponents(string: s)?.host, !h.isEmpty else { return .null }
        return .string(String(h.prefix(253)))
    }

    /// `com.apple.quarantine` is "flags;hex-time;agent;uuid".
    static func quarantineAgent(_ path: String) -> String? {
        var buf = [CChar](repeating: 0, count: 1024)
        let n = getxattr(path, "com.apple.quarantine", &buf, buf.count, 0, XATTR_NOFOLLOW)
        guard n > 0 else { return nil }
        let s = String(decoding: buf.prefix(n).map { UInt8(bitPattern: $0) }, as: UTF8.self).split(separator: ";", omittingEmptySubsequences: false)
        return s.count >= 3 ? String(s[2].prefix(128)) : nil
    }

    static func downloads(_ dir: String, since: Date) -> JSONValue {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else { return ["status": "not_permitted_or_missing"] }
        var rows: [(Date, JSONValue)] = []
        for name in names where !name.hasPrefix(".") {
            let path = dir + "/" + name
            var st = stat()
            guard lstat(path, &st) == 0 else { continue }
            let mtime = Date(timeIntervalSince1970: TimeInterval(st.st_mtimespec.tv_sec))
            guard mtime >= since else { continue }
            let isFile = (st.st_mode & S_IFMT) == S_IFREG
            let sha: JSONValue = isFile && st.st_size <= maxHashBytes ? (Containment.sha256(path: path).map(JSONValue.string) ?? .null) : .null
            rows.append((mtime, [
                "name": .string(String(name.prefix(255))), "kind": .string(isFile ? "file" : (st.st_mode & S_IFMT) == S_IFDIR ? "folder" : "other"),
                "size": .int(Int64(st.st_size)), "modified_at": .string(UTCTimestamp.format(micros: UTCTimestamp.micros(mtime))),
                "sha256": sha, "quarantine_agent": quarantineAgent(path).map(JSONValue.string) ?? .null,
            ]))
        }
        rows.sort { $0.0 > $1.0 }
        return ["status": "ok", "items": .array(rows.prefix(maxDownloads).map(\.1)), "truncated": .bool(rows.count > maxDownloads)]
    }

    static func quarantineEvents(_ dbPath: String, since: Date) -> JSONValue {
        guard FileManager.default.fileExists(atPath: dbPath) else { return ["status": "missing"] }
        var db: OpaquePointer?
        guard sqlite3_open_v2("file:\(dbPath)?mode=ro&immutable=1", &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nil) == SQLITE_OK, let db else {
            if db != nil { sqlite3_close(db) }
            return ["status": "not_permitted"]
        }
        defer { sqlite3_close(db) }
        let sql = """
            SELECT LSQuarantineTimeStamp, LSQuarantineAgentBundleIdentifier, LSQuarantineAgentName, LSQuarantineOriginURLString, LSQuarantineDataURLString
            FROM LSQuarantineEvent WHERE LSQuarantineTimeStamp >= ? ORDER BY LSQuarantineTimeStamp DESC LIMIT \(maxEvents)
            """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return ["status": "unreadable"] }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, since.timeIntervalSinceReferenceDate)  // Mac absolute time
        func text(_ i: Int32) -> String? { sqlite3_column_text(stmt, i).map { String(cString: $0) } }
        var rows: [JSONValue] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            let t = Date(timeIntervalSinceReferenceDate: sqlite3_column_double(stmt, 0))
            rows.append([
                "at": .string(UTCTimestamp.format(micros: UTCTimestamp.micros(t))),
                "agent": (text(1) ?? text(2)).map { .string(String($0.prefix(128))) } ?? .null,
                "origin_host": host(text(3)), "data_host": host(text(4)),
            ])
        }
        return ["status": "ok", "items": .array(rows)]
    }

    static func bootTime() -> Date? {
        var tv = timeval()
        var size = MemoryLayout<timeval>.size
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        guard sysctl(&mib, 2, &tv, &size, nil, 0) == 0 else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(tv.tv_sec))
    }
}
