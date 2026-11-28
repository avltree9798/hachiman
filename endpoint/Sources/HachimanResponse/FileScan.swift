import Darwin
import Foundation
import HachimanDomain

/// Hashes files in the places Mac malware usually lands, for file reputation (FILE-001):
/// each user's Downloads, shared and temporary folders, the main program of every app in
/// /Applications and ~/Applications, and every login item's program. Hashes are cached
/// by file identity (device, inode, size, modification time), so later scans only hash
/// what changed; each scan is bounded in files and bytes. Only paths and hashes leave
/// the responder, and the daemon keeps only the ones that match the malware list.
public final class FileScan: @unchecked Sendable {
    public static let maxFiles = 20_000
    public static let maxBytesPerScan: Int64 = 2 << 30
    public static let maxFileBytes: off_t = 100 << 20
    static let recentDays: TimeInterval = 30

    struct Key: Hashable { let dev: Int32; let ino: UInt64; let size: off_t; let mtime: Int }
    let lock = NSLock()
    var cache: [String: (Key, String)] = [:]
    let usersRoot: String
    let extraRoots: [String]

    public init(usersRoot: String = "/Users", extraRoots: [String] = ["/Users/Shared", "/private/tmp", "/private/var/tmp"]) {
        self.usersRoot = usersRoot
        self.extraRoots = extraRoots
    }

    /// Shared by the walk and the per-file hashing (a reference, so both can update it).
    final class Budget { var files = 0; var bytes: Int64 = 0; var incomplete = false; var skipped: [String: Int] = [:] }

    public func scan(persistencePrograms: [String] = PersistenceInventory.collect().compactMap(\.executablePath), now: Date = Date()) -> JSONValue {
        var out: [JSONValue] = []
        let budget = Budget()
        var seenPaths = Set<String>()
        func add(_ path: String) {
            guard !seenPaths.contains(path) else { return }
            seenPaths.insert(path)
            if let sha = hash(path, budget: budget) { out.append(["path": .string(String(path.prefix(1024))), "sha256": .string(sha)]) }
        }
        let users = ((try? FileManager.default.contentsOfDirectory(atPath: usersRoot)) ?? []).filter { !$0.hasPrefix(".") && $0 != "Shared" }.sorted()
        let since = now.addingTimeInterval(-Self.recentDays * 86_400)
        for u in users.prefix(50) {
            walk(usersRoot + "/" + u + "/Downloads", depth: 2, since: since, budget: budget, visit: add)
        }
        for r in extraRoots { walk(r, depth: 3, since: nil, budget: budget, visit: add) }
        for dir in ["/Applications"] + users.prefix(50).map({ usersRoot + "/" + $0 + "/Applications" }) {
            for app in ((try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []).filter({ $0.hasSuffix(".app") }).sorted() {
                if let exe = Self.mainExecutable(dir + "/" + app) { add(exe) }
            }
        }
        for p in persistencePrograms.prefix(2000) where p.hasPrefix("/") { add(p) }
        // Forget files that are gone, so the cache can't grow without bound.
        lock.withLock { cache = cache.filter { seenPaths.contains($0.key) } }
        return ["files": .array(out), "skipped": .object(budget.skipped.mapValues { .int(Int64($0)) }), "incomplete": .bool(budget.incomplete)]
    }

    static func mainExecutable(_ app: String) -> String? {
        guard let info = NSDictionary(contentsOfFile: app + "/Contents/Info.plist"), let name = info["CFBundleExecutable"] as? String,
            !name.contains("/"), !name.isEmpty
        else { return nil }
        return app + "/Contents/MacOS/" + name
    }

    func walk(_ dir: String, depth: Int, since: Date?, budget: Budget, visit: (String) -> Void) {
        guard depth >= 0, budget.files < Self.maxFiles else { budget.incomplete = budget.incomplete || depth >= 0; return }
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else {
            if errno == EPERM || errno == EACCES { budget.skipped["not_permitted", default: 0] += 1 }
            return
        }
        for n in names.sorted() {
            let path = dir + "/" + n
            var st = stat()
            guard lstat(path, &st) == 0 else { continue }
            switch st.st_mode & S_IFMT {
            case S_IFREG:
                if let since, Date(timeIntervalSince1970: TimeInterval(st.st_mtimespec.tv_sec)) < since { continue }
                visit(path)
            case S_IFDIR where !n.hasSuffix(".app"):
                walk(path, depth: depth - 1, since: since, budget: budget, visit: visit)
            case S_IFDIR:
                if let exe = Self.mainExecutable(path) { visit(exe) }  // an app bundle in Downloads
            default: continue  // symlinks and devices are never followed
            }
        }
    }

    func hash(_ path: String, budget: Budget) -> String? {
        var st = stat()
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        guard st.st_size > 0, st.st_size <= Self.maxFileBytes else { budget.skipped["too_large_or_empty", default: 0] += 1; return nil }
        let key = Key(dev: st.st_dev, ino: st.st_ino, size: st.st_size, mtime: st.st_mtimespec.tv_sec)
        budget.files += 1
        if let cached = lock.withLock({ cache[path] }), cached.0 == key { return cached.1 }
        guard budget.bytes + Int64(st.st_size) <= Self.maxBytesPerScan else { budget.incomplete = true; return nil }
        budget.bytes += Int64(st.st_size)
        guard let sha = Containment.sha256(path: path) else { budget.skipped["unreadable", default: 0] += 1; return nil }
        lock.withLock { cache[path] = (key, sha) }
        return sha
    }
}
