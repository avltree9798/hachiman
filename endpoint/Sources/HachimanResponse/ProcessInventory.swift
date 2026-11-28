import Darwin
import Foundation
import HachimanDomain
import Security

/// A point-in-time list of running processes for the console: identity (pid +
/// exact start time, which is what kill_process needs), parent, user, path and
/// code-signing identity. Bounded in count and size. No arguments or
/// environment are collected (they can hold secrets).
public enum ProcessInventory {
    public static let maxProcesses = 2500
    static let maxBytes = 240 * 1024

    public static func collect() -> JSONValue {
        let count = proc_listallpids(nil, 0)
        var pids = [pid_t](repeating: 0, count: Int(max(count, 0)) + 64)
        let n = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
        var rows: [JSONValue] = []
        var bytes = 0
        var truncated = false
        for pid in pids.prefix(max(0, n)).sorted() where pid > 0 {
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { continue }
            let start = Int64(info.pbi_start_tvsec) * 1_000_000 + Int64(info.pbi_start_tvusec)
            let path = ProcessResponder.executablePath(pid: pid)
            let signing = signingInfo(pid)
            let row: JSONValue = .array([
                .int(Int64(pid)), .int(Int64(info.pbi_ppid)), .int(Int64(info.pbi_uid)), .int(start),
                path.map { .string(String($0.prefix(1024))) } ?? .null,
                signing.team.map { .string($0) } ?? .null, signing.identifier.map { .string(String($0.prefix(256))) } ?? .null,
                .bool(signing.platform),
            ])
            bytes += row.canonicalData().count + 1
            if rows.count >= maxProcesses || bytes > maxBytes { truncated = true; break }
            rows.append(row)
        }
        return [
            "captured_at": .string(UTCTimestamp.format(micros: UTCTimestamp.micros(Date()))),
            "columns": ["pid", "ppid", "uid", "start_time", "path", "team_id", "signing_id", "platform"],
            "processes": .array(rows), "truncated": .bool(truncated),
        ]
    }

    static func signingInfo(_ pid: pid_t) -> (team: String?, identifier: String?, platform: Bool) {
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
