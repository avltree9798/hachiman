#if os(macOS)
import CryptoKit
import Darwin
import Foundation
import HachimanDomain

/// Filesystem identity used for hash provenance and cache keys (REQ-EPT-013).
public struct FileIdentity: Sendable, Hashable, Codable {
    public let device: UInt64
    public let inode: UInt64
    public let size: Int64
    public let mtimeNanos: Int64
    public let ctimeNanos: Int64
    public let mode: UInt32

    public init(device: UInt64, inode: UInt64, size: Int64, mtimeNanos: Int64, ctimeNanos: Int64, mode: UInt32) {
        self.device = device
        self.inode = inode
        self.size = size
        self.mtimeNanos = mtimeNanos
        self.ctimeNanos = ctimeNanos
        self.mode = mode
    }

    public init(_ st: stat) {
        device = UInt64(bitPattern: Int64(st.st_dev))
        inode = UInt64(st.st_ino)
        size = Int64(st.st_size)
        mtimeNanos = Int64(st.st_mtimespec.tv_sec) * 1_000_000_000 + Int64(st.st_mtimespec.tv_nsec)
        ctimeNanos = Int64(st.st_ctimespec.tv_sec) * 1_000_000_000 + Int64(st.st_ctimespec.tv_nsec)
        mode = UInt32(st.st_mode)
    }

    /// Identity without following a final symlink.
    public static func lstat(_ path: String) -> FileIdentity? {
        var st = stat()
        guard Darwin.lstat(path, &st) == 0 else { return nil }
        return FileIdentity(st)
    }

    var isRegular: Bool { (mode & UInt32(S_IFMT)) == UInt32(S_IFREG) }
}

public enum HashUnavailableReason: String, Sendable, Codable {
    case invalidPath = "invalid_path", notFound = "not_found", permissionDenied = "permission_denied"
    case symlink, pathMismatch = "path_mismatch", notRegularFile = "not_regular_file", tooLarge = "too_large"
    case identityMismatch = "identity_mismatch", changedDuringHash = "changed_during_hash", timeout, ioError = "io_error"
    case queueSaturated = "queue_saturated", expired
}

public enum HashOutcome: Sendable, Equatable {
    case verified(HachimanDomain.SHA256Digest, FileIdentity)
    case skippedPlatformBinary
    case unavailable(HashUnavailableReason)

    public static func == (a: HashOutcome, b: HashOutcome) -> Bool {
        switch (a, b) {
        case let (.verified(d1, i1), .verified(d2, i2)): d1 == d2 && i1 == i2
        case (.skippedPlatformBinary, .skippedPlatformBinary): true
        case let (.unavailable(r1), .unavailable(r2)): r1 == r2
        default: false
        }
    }
}

/// Bounded LRU of verified results only. A hit is never a substitute for
/// validating the file's current identity (REQ-EPT-013a).
public final class HashCache: @unchecked Sendable {
    private let lock = NSLock()
    private var map: [FileIdentity: (HachimanDomain.SHA256Digest, UInt64)] = [:]
    private var tick: UInt64 = 0
    public let capacity: Int
    public private(set) var hits = 0

    public init(capacity: Int) { self.capacity = max(1, capacity) }

    public var count: Int { lock.withLock { map.count } }

    public func lookup(_ id: FileIdentity) -> HachimanDomain.SHA256Digest? {
        lock.withLock {
            guard let (d, _) = map[id] else { return nil }
            tick += 1
            map[id] = (d, tick)
            hits += 1
            return d
        }
    }

    public func insert(_ id: FileIdentity, _ d: HachimanDomain.SHA256Digest) {
        lock.withLock {
            tick += 1
            if map[id] == nil, map.count >= capacity, let victim = map.min(by: { $0.value.1 < $1.value.1 })?.key {
                map.removeValue(forKey: victim)
            }
            map[id] = (d, tick)
        }
    }

    public func invalidate(device: UInt64, inode: UInt64) {
        lock.withLock { map = map.filter { !($0.key.device == device && $0.key.inode == inode) } }
    }
}

/// Fixed, automatic exec-only hashing inside the privileged extension
/// (REQ-EPT-012/031). It is never reachable through an arbitrary-path RPC.
/// It never reads anything but the observed exec target, and it never claims
/// an atomic measurement of the executed bytes.
public struct ExecutableHasher: Sendable {
    public struct Limits: Sendable {
        public var maxFileBytes: Int64
        public var chunkBytes: Int
        public var maxWallMicros: Int64
        public init(maxFileBytes: Int64 = 512 << 20, chunkBytes: Int = 1 << 20, maxWallMicros: Int64 = 10_000_000) {
            self.maxFileBytes = maxFileBytes
            self.chunkBytes = chunkBytes
            self.maxWallMicros = maxWallMicros
        }
    }

    public let limits: Limits
    public init(limits: Limits = Limits()) { self.limits = limits }

    static func validPath(_ p: String) -> Bool {
        guard p.hasPrefix("/"), !p.contains("\0"), p.utf8.count < Int(PATH_MAX) else { return false }
        return !p.split(separator: "/", omittingEmptySubsequences: false).dropFirst().contains { $0 == "." || $0 == ".." || $0.isEmpty }
    }

    /// True only if `path` is on the read-only sealed system snapshot mounted at "/".
    public static func isOnSealedSystemVolume(path: String) -> Bool {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        return sealedVolume(fd: fd)
    }

    static func sealedVolume(fd: Int32) -> Bool {
        var fs = statfs()
        guard fstatfs(fd, &fs) == 0 else { return false }
        let mountedOn = withUnsafePointer(to: &fs.f_mntonname) { $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) } }
        let flags = UInt32(fs.f_flags)
        return mountedOn == "/" && (flags & UInt32(MNT_RDONLY)) != 0 && (flags & UInt32(MNT_SNAPSHOT)) != 0
    }

    public func hash(path: String, observed: FileIdentity?, isPlatformBinary: Bool, cache: HashCache? = nil) -> HashOutcome {
        guard Self.validPath(path) else { return .unavailable(.invalidPath) }
        let start = Self.monotonicMicros()
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0 {
            switch errno {
            case ENOENT, ENOTDIR: return .unavailable(.notFound)
            case EACCES, EPERM: return .unavailable(.permissionDenied)
            case ELOOP: return .unavailable(.symlink)
            default: return .unavailable(.ioError)
            }
        }
        defer { close(fd) }

        // Reject traversal through symlinked intermediate components: the
        // descriptor's kernel path must equal the observed (kernel-resolved) path.
        var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        guard fcntl(fd, F_GETPATH, &buf) != -1 else { return .unavailable(.pathMismatch) }
        let kernelPath = String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        guard kernelPath == path else { return .unavailable(.pathMismatch) }

        var st = stat()
        guard fstat(fd, &st) == 0 else { return .unavailable(.ioError) }
        let before = FileIdentity(st)
        guard before.isRegular else { return .unavailable(.notRegularFile) }
        if let observed, observed != before { return .unavailable(.identityMismatch) }

        if isPlatformBinary, Self.sealedVolume(fd: fd) { return .skippedPlatformBinary }
        guard before.size <= limits.maxFileBytes else { return .unavailable(.tooLarge) }

        if let cache, let hit = cache.lookup(before) {
            return Self.stillSame(fd: fd, path: path, before: before) ? .verified(hit, before) : .unavailable(.changedDuringHash)
        }

        var hasher = SHA256()
        var offset: off_t = 0
        var chunk = [UInt8](repeating: 0, count: max(4096, limits.chunkBytes))
        while offset < before.size {
            if Self.monotonicMicros() - start > limits.maxWallMicros { return .unavailable(.timeout) }
            let want = min(chunk.count, Int(before.size - offset))
            let n = chunk.withUnsafeMutableBytes { pread(fd, $0.baseAddress, want, offset) }
            if n < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                return .unavailable(.ioError)
            }
            if n == 0 { return .unavailable(.changedDuringHash) }  // truncated underneath us
            chunk.withUnsafeBytes { hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: $0[0..<n])) }
            offset += off_t(n)
        }
        guard Self.stillSame(fd: fd, path: path, before: before) else { return .unavailable(.changedDuringHash) }
        let digest = HachimanDomain.SHA256Digest(bytes: Array(hasher.finalize()))!
        cache?.insert(before, digest)
        return .verified(digest, before)
    }

    /// Post-read check: same descriptor identity, and the path still names the
    /// same inode (not replaced or unlinked).
    static func stillSame(fd: Int32, path: String, before: FileIdentity) -> Bool {
        var st = stat()
        guard fstat(fd, &st) == 0, FileIdentity(st) == before, let now = FileIdentity.lstat(path) else { return false }
        return now == before
    }

    static func monotonicMicros() -> Int64 { Int64(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000) }
}
#endif
