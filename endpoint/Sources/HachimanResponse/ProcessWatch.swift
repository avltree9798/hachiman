import Darwin
import Foundation
import HachimanDomain

/// Process starts without Endpoint Security: the root responder lists processes and
/// reports only those it hasn't reported before, with their arguments, so behaviour
/// rules can run on the Mac. Polling misses processes that start and exit between
/// polls; that's the documented limit until the ES entitlement arrives.
///
/// Arguments are for on-device rule evaluation only. The daemon never uploads or
/// stores them (the evidence allowlist drops them; unmatched polled events aren't kept).
public final class ProcessWatch: @unchecked Sendable {
    public static let maxNewPerPoll = 400
    public static let maxArgBytes = 2048
    static let maxArgCount = 64

    let lock = NSLock()
    var seen: [pid_t: Int64] = [:]  // pid -> start time of the instance already reported
    var hashes: [String: (FileScan.Key, String)] = [:]  // executable path -> identity + SHA-256
    public static let maxHashBytesPerPoll: Int64 = 256 << 20

    /// SHA-256 of a non-Apple executable, cached by file identity; bounded per poll so a burst of
    /// new large programs can't stall polling (they're hashed on a later poll instead).
    func executableHash(_ path: String, budget: inout Int64) -> String? {
        var st = stat()
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size > 0, st.st_size <= FileScan.maxFileBytes else { return nil }
        let key = FileScan.Key(dev: st.st_dev, ino: st.st_ino, size: st.st_size, mtime: st.st_mtimespec.tv_sec)
        if let c = lock.withLock({ hashes[path] }), c.0 == key { return c.1 }
        guard budget >= Int64(st.st_size) else { return nil }
        budget -= Int64(st.st_size)
        guard let sha = Containment.sha256(path: path) else { return nil }
        lock.withLock {
            if hashes.count > 5000 { hashes.removeAll() }
            hashes[path] = (key, sha)
        }
        return sha
    }

    public init() {}

    struct Info { let pid: pid_t; let ppid: pid_t; let uid: UInt32; let start: Int64 }

    static func info(_ pid: pid_t) -> Info? {
        var bsd = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, size) == size else { return nil }
        return Info(pid: pid, ppid: pid_t(bsd.pbi_ppid), uid: bsd.pbi_uid, start: Int64(bsd.pbi_start_tvsec) * 1_000_000 + Int64(bsd.pbi_start_tvusec))
    }

    /// argv via KERN_PROCARGS2: [argc: Int32][exec path\0][padding \0...][argv[0]\0 ... argv[argc-1]\0][env...]
    public static func arguments(_ pid: pid_t) -> [String]? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
        var buf = [UInt8](repeating: 0, count: min(size, 256 * 1024))
        size = buf.count
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0, size > 4 else { return nil }
        let argc = Int(buf.withUnsafeBytes { $0.load(as: Int32.self) })
        var i = 4
        while i < size, buf[i] != 0 { i += 1 }  // exec path
        while i < size, buf[i] == 0 { i += 1 }  // padding
        var args: [String] = []
        var total = 0
        while i < size, args.count < min(argc, maxArgCount) {
            let start = i
            while i < size, buf[i] != 0 { i += 1 }
            let s = String(decoding: buf[start..<i], as: UTF8.self)
            total += s.utf8.count + 1
            if total > maxArgBytes { args.append(String(s.prefix(max(0, maxArgBytes - (total - s.utf8.count - 1))))); break }
            args.append(s)
            i += 1
        }
        return args
    }

    /// CS_OPS_STATUS code-signing flags (csops is in libSystem but not in the SDK headers).
    static let csops: (@convention(c) (pid_t, UInt32, UnsafeMutableRawPointer?, Int) -> Int32)? = {
        guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "csops") else { return nil }  // RTLD_DEFAULT
        return unsafeBitCast(sym, to: (@convention(c) (pid_t, UInt32, UnsafeMutableRawPointer?, Int) -> Int32).self)
    }()

    static func signingFlags(_ pid: pid_t) -> UInt32? {
        guard let csops else { return nil }
        var flags: UInt32 = 0
        return csops(pid, 0, &flags, MemoryLayout<UInt32>.size) == 0 ? flags : nil
    }

    /// Processes started since the last call (the first call reports everything running).
    public func poll() -> JSONValue {
        let count = proc_listallpids(nil, 0)
        var pids = [pid_t](repeating: 0, count: Int(max(count, 0)) + 64)
        let n = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
        let infos = pids.prefix(max(0, n)).filter { $0 > 0 }.compactMap(Self.info)
        let starts = Dictionary(infos.map { ($0.pid, $0.start) }, uniquingKeysWith: { a, _ in a })
        var fresh: [Info] = []
        lock.withLock {
            for i in infos where seen[i.pid] != i.start { fresh.append(i) }
            seen = starts  // exited processes are forgotten, so a reused PID is reported again
        }
        fresh.sort { $0.start < $1.start }  // parents before children
        var rows: [JSONValue] = []
        var hashBudget = Self.maxHashBytesPerPoll
        for i in fresh.prefix(Self.maxNewPerPoll) {
            guard let path = ProcessResponder.executablePath(pid: i.pid) else { continue }
            let sig = ProcessInventory.signingInfo(i.pid)
            var r: [String: JSONValue] = [
                "pid": .int(Int64(i.pid)), "ppid": .int(Int64(i.ppid)), "uid": .int(Int64(i.uid)), "start_time": .int(i.start),
                "executable_path": .string(String(path.prefix(1024))), "is_platform_binary": .bool(sig.platform),
            ]
            if let p = starts[i.ppid] { r["ppid_start_time"] = .int(p) }
            if let t = sig.team { r["team_id"] = .string(t) }
            if let s = sig.identifier { r["signing_id"] = .string(String(s.prefix(256))) }
            if let f = Self.signingFlags(i.pid) { r["signing_flags"] = .int(Int64(f)) }
            if let a = Self.arguments(i.pid) { r["args"] = .array(a.map { .string($0) }) }
            if !sig.platform, let sha = executableHash(path, budget: &hashBudget) { r["sha256"] = .string(sha) }
            rows.append(.object(r))
        }
        return ["processes": .array(rows), "dropped": .int(Int64(max(0, fresh.count - Self.maxNewPerPoll)))]
    }
}
