import CryptoKit
import Darwin
import Foundation
import HachimanDomain

/// Kills every running process whose executable has a given SHA-256, and
/// optionally quarantines those executables. Hashes are computed here (root),
/// never taken from the caller; Apple platform binaries, Hachiman itself and
/// protected paths are never touched.
public struct Containment: Sendable {
    public struct Outcome: Sendable {
        public var killed: [Int32] = []
        public var quarantined: [String] = []
        public var skippedPlatform = 0
        public var skippedProtected = 0
        public var failed: [String] = []

        public var json: JSONValue {
            ["killed": .array(killed.map { .int(Int64($0)) }), "quarantined": .array(quarantined.map { .string($0) }),
             "skipped_platform": .int(Int64(skippedPlatform)), "skipped_protected": .int(Int64(skippedProtected)),
             "failed": .array(failed.prefix(20).map { .string($0) })]
        }
    }

    static let maxHashBytes: off_t = 1 << 30
    let vault: FileQuarantine
    let protectedPrefixes: [String]

    public init(vault: FileQuarantine, protectedPrefixes: [String] = ProcessResponder.defaultProtectedPrefixes) {
        self.vault = vault
        self.protectedPrefixes = protectedPrefixes
    }

    static func sha256(path: String) -> String? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size <= maxHashBytes else { return nil }
        return try? FileQuarantine.hash(fd)
    }

    public func contain(sha256 target: String, quarantine: Bool, commandID: String) -> Outcome {
        var out = Outcome()
        var hashes: [String: String?] = [:]  // executable path -> sha256 (computed once)
        var matchedPaths: Set<String> = []
        let count = proc_listallpids(nil, 0)
        var pids = [pid_t](repeating: 0, count: Int(max(count, 0)) + 64)
        let n = Int(proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
        for pid in pids.prefix(max(0, n)) where pid > 1 && pid != getpid() {
            guard let path = ProcessResponder.executablePath(pid: pid), let start = ProcessResponder.startTimeMicros(pid: pid) else { continue }
            let hash: String?
            if let cached = hashes[path] { hash = cached } else {
                hash = Self.sha256(path: path)
                hashes[path] = hash
            }
            guard hash == target else { continue }
            if ProcessInventory.signingInfo(pid).platform { out.skippedPlatform += 1; continue }
            if protectedPrefixes.contains(where: { path.hasPrefix($0) }) { out.skippedProtected += 1; continue }
            do {
                try ProcessResponder(protectedPathPrefixes: protectedPrefixes).kill(pid: pid, expectedStartMicros: start)
                out.killed.append(pid)
                matchedPaths.insert(path)
            } catch let f as ResponseFailure {
                if f != .processNotFound { out.failed.append("kill \(pid): \(f.rawValue)") }
            } catch {}
        }
        if quarantine {
            for path in matchedPaths.sorted() {
                do {
                    _ = try vault.quarantine(path: path, sha256: target, commandID: commandID)
                    out.quarantined.append(path)
                } catch let f as ResponseFailure {
                    out.failed.append("quarantine: \(f.rawValue)")
                } catch {}
            }
        }
        return out
    }
}
