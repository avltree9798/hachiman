import Darwin
import Foundation
import HachimanDomain
import Security

/// A point-in-time list of running processes for the console: identity (pid +
/// exact start time, which is what kill_process needs), parent, user, path and
/// code-signing identity. Bounded in count and size. No arguments or
/// environment are collected (they can hold secrets).
public enum ProcessInventory {
    public static let maxProcesses = 5000
    static let maxBytes = 240 * 1024

    public static func collect() -> JSONValue {
        let count = proc_listallpids(nil, 0)
        var pids = [pid_t](repeating: 0, count: Int(max(count, 0)) + 64)
        let n = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
        struct Proc { let pid: pid_t; let ppid: UInt32; let uid: UInt32; let start: Int64; let path: String? }
        var procs: [Proc] = []
        for pid in pids.prefix(max(0, n)) where pid > 0 {
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { continue }
            procs.append(Proc(pid: pid, ppid: info.pbi_ppid, uid: info.pbi_uid,
                              start: Int64(info.pbi_start_tvsec) * 1_000_000 + Int64(info.pbi_start_tvusec),
                              path: ProcessResponder.executablePath(pid: pid)))
        }
        // Newest first: if the list must be truncated, the oldest processes are the ones dropped.
        procs.sort { $0.start != $1.start ? $0.start > $1.start : $0.pid > $1.pid }

        var strings: [String] = []
        var index: [String: Int] = [:]
        func intern(_ s: String?) -> JSONValue {
            guard let s else { return .int(-1) }
            if let i = index[s] { return .int(Int64(i)) }
            index[s] = strings.count
            strings.append(s)
            return .int(Int64(strings.count - 1))
        }
        var signing: [String: (team: String?, identifier: String?, platform: Bool)] = [:]  // per executable
        var rows: [JSONValue] = []
        var bytes = 0
        var truncated = false
        for p in procs {
            let sig: (team: String?, identifier: String?, platform: Bool)
            if let path = p.path, let cached = signing[path] { sig = cached } else {
                sig = signingInfo(p.pid)
                if let path = p.path { signing[path] = sig }
            }
            let newStrings = [p.path, sig.team, sig.identifier].compactMap { $0 }.filter { index[$0] == nil }.reduce(0) { $0 + $1.utf8.count + 3 }
            let row: JSONValue = .array([
                .int(Int64(p.pid)), .int(Int64(p.ppid)), .int(Int64(p.uid)), .int(p.start),
                intern(p.path.map { String($0.prefix(1024)) }), intern(sig.team), intern(sig.identifier.map { String($0.prefix(256)) }),
                .bool(sig.platform),
            ])
            bytes += row.canonicalData().count + 1 + newStrings
            if rows.count >= maxProcesses || bytes > maxBytes { truncated = true; break }
            rows.append(row)
        }
        return [
            "captured_at": .string(UTCTimestamp.format(micros: UTCTimestamp.micros(Date()))),
            "columns": ["pid", "ppid", "uid", "start_time", "path", "team_id", "signing_id", "platform"],
            "strings": .array(strings.map { .string($0) }),
            "processes": .array(rows), "truncated": .bool(truncated), "total": .int(Int64(procs.count)),
        ]
    }

    public static func signingInfo(_ pid: pid_t) -> (team: String?, identifier: String?, platform: Bool) {
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary, [], &code) == errSecSuccess,
            let code else { return (nil, nil, false) }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return (nil, nil, false) }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
            let dict = info as? [String: Any] else { return (nil, nil, false) }
        let team = dict[kSecCodeInfoTeamIdentifier as String] as? String
        let ident = dict[kSecCodeInfoIdentifier as String] as? String
        let platform = ((dict[kSecCodeInfoPlatformIdentifier as String] as? NSNumber)?.intValue ?? 0) != 0
        return (team, ident, platform)
    }
}
