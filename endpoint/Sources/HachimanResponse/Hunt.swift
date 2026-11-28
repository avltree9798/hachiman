import CryptoKit
import Darwin
import Foundation
import HachimanActions
import HachimanDomain

public enum HuntQuery: Sendable, Equatable {
    case sha256(String)
    case bundleID(String)
    case persistenceLabel(String)
    case path(String)

    /// Strict: only these four types, with validated values.
    public init?(type: String, value: String) {
        switch type {
        case "sha256":
            guard value.utf8.count == 64, value.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }) else { return nil }
            self = .sha256(value)
        case "bundle_id", "persistence_label":
            guard (1...255).contains(value.utf8.count), value.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7F }) else { return nil }
            self = type == "bundle_id" ? .bundleID(value) : .persistenceLabel(value)
        case "path":
            guard value.hasPrefix("/"), value.utf8.count <= 1024, !value.contains("\u{0}"),
                !value.split(separator: "/").contains("..") else { return nil }
            self = .path(value)
        default:
            return nil
        }
    }
}

/// Read-only searches on this Mac for an indicator, run as root by the responder.
public enum Hunt {
    static let maxMatches = 200

    public static func run(_ q: HuntQuery, persistenceRoots: [(String, String)] = PersistenceInventory.defaultRoots(),
                           appRoots: [String] = SoftwareInventory.defaultRoots + ["/System/Applications"]) -> JSONValue {
        var out: [JSONValue] = []
        switch q {
        case .sha256(let target):
            var hashes: [String: String?] = [:]
            func hash(_ p: String) -> String? {
                if let h = hashes[p] { return h }
                let h = Containment.sha256(path: p)
                hashes[p] = h
                return h
            }
            let count = proc_listallpids(nil, 0)
            var pids = [pid_t](repeating: 0, count: Int(max(count, 0)) + 64)
            let n = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
            for pid in pids.prefix(max(0, n)) where pid > 0 && out.count < maxMatches {
                guard let path = ProcessResponder.executablePath(pid: pid), hash(path) == target else { continue }
                out.append(["where": "process", "pid": .int(Int64(pid)), "path": .string(path),
                            "start_time": ProcessResponder.startTimeMicros(pid: pid).map { .int($0) } ?? .null])
            }
            for item in PersistenceInventory.collect(roots: persistenceRoots) where item.executableSHA256 == target && out.count < maxMatches {
                out.append(["where": "persistence", "path": .string(item.plistPath), "label": item.label.map { .string($0) } ?? .null])
            }
            for app in apps(appRoots) where out.count < maxMatches {
                if let exe = app.executable, hash(exe) == target { out.append(["where": "application", "path": .string(app.path)]) }
            }
        case .bundleID(let id):
            for app in apps(appRoots) where app.bundleID == id && out.count < maxMatches {
                out.append(["where": "application", "path": .string(app.path), "version": app.version.map { .string($0) } ?? .null])
            }
        case .persistenceLabel(let label):
            let l = label.lowercased()
            for item in PersistenceInventory.collect(roots: persistenceRoots) where item.label?.lowercased() == l && out.count < maxMatches {
                out.append(["where": "persistence", "path": .string(item.plistPath), "label": .string(item.label ?? label),
                            "executable_path": item.executablePath.map { .string($0) } ?? .null,
                            "signature": .string(item.signatureStatus)])
            }
        case .path(let p):
            var st = stat()
            if lstat(p, &st) == 0 {
                let kind = (st.st_mode & S_IFMT) == S_IFREG ? "file" : (st.st_mode & S_IFMT) == S_IFDIR ? "directory" : (st.st_mode & S_IFMT) == S_IFLNK ? "symlink" : "other"
                var m: [String: JSONValue] = ["where": "filesystem", "path": .string(p), "kind": .string(kind), "size": .int(Int64(st.st_size)),
                                              "owner_uid": .int(Int64(st.st_uid))]
                if kind == "file", let h = Containment.sha256(path: p) { m["sha256"] = .string(h) }
                out.append(.object(m))
            }
        }
        return ["matches": .array(out), "truncated": .bool(out.count >= maxMatches)]
    }

    struct App { let path: String; let bundleID: String?; let version: String?; let executable: String? }

    static func apps(_ roots: [String]) -> [App] {
        var out: [App] = []
        for root in roots {
            for name in ((try? FileManager.default.contentsOfDirectory(atPath: root)) ?? []).sorted() where name.hasSuffix(".app") {
                let path = root + "/" + name
                let info = NSDictionary(contentsOfFile: path + "/Contents/Info.plist") as? [String: Any] ?? [:]
                let exe = (info["CFBundleExecutable"] as? String).map { path + "/Contents/MacOS/" + $0 }
                out.append(App(path: path, bundleID: info["CFBundleIdentifier"] as? String,
                               version: info["CFBundleShortVersionString"] as? String, executable: exe))
            }
        }
        return out
    }
}
