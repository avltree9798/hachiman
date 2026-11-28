import Darwin
import Foundation

/// Hardened private-file primitives for the daemon's database directory and
/// service credential (REQ-EPT-027/032). Every operation checks owner, mode
/// and type through descriptors opened with O_NOFOLLOW, rejects symlinks and
/// extra hard links, and writes through an exclusive temporary file followed
/// by fsync and an atomic rename. No shell, no environment, no logging of contents.
public enum PrivateFiles {
    public struct Error: Swift.Error, Sendable, Equatable, CustomStringConvertible {
        public let reason: String
        public let path: String
        public var description: String { "private file error (\(reason)): \(path)" }
    }

    static func fail(_ reason: String, _ path: String) -> Error { Error(reason: reason, path: path) }

    static func validAbsolute(_ path: String) -> Bool {
        path.hasPrefix("/") && !path.contains("\0")
            && !path.split(separator: "/", omittingEmptySubsequences: false).dropFirst().contains { $0 == "." || $0 == ".." || $0.isEmpty }
    }

    /// Creates `path` with mode 0700 if missing, then verifies it is a real
    /// directory owned by the current user with no group/other access.
    public static func ensurePrivateDirectory(_ path: String) throws {
        guard validAbsolute(path) else { throw fail("invalid_path", path) }
        if mkdir(path, 0o700) != 0, errno != EEXIST { throw fail("mkdir_failed", path) }
        let fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw fail(errno == ELOOP || errno == ENOTDIR ? "symlink_or_not_directory" : "open_failed", path) }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0 else { throw fail("stat_failed", path) }
        guard (st.st_mode & S_IFMT) == S_IFDIR else { throw fail("not_directory", path) }
        guard st.st_uid == geteuid() else { throw fail("wrong_owner", path) }
        guard (st.st_mode & 0o077) == 0 else { throw fail("insecure_mode", path) }
    }

    static func parent(_ path: String) -> String { (path as NSString).deletingLastPathComponent }

    /// Verifies (never creates or changes) a private directory owned by `owner`.
    static func checkPrivateDirectory(_ path: String, owner: uid_t) throws {
        guard validAbsolute(path) else { throw fail("invalid_path", path) }
        let fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw fail(errno == ENOENT ? "not_found" : "symlink_or_not_directory", path) }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0 else { throw fail("stat_failed", path) }
        guard (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == owner, (st.st_mode & 0o077) == 0 else { throw fail("wrong_owner", path) }
    }

    /// Reads a private regular file: owner-only mode, single link, not a symlink, bounded size.
    /// `owner` defaults to the current user. Root reading the daemon's credential
    /// names the service account explicitly; the directory is then only verified.
    public static func readPrivate(_ path: String, maxBytes: Int, owner: uid_t = geteuid()) throws -> Data {
        guard validAbsolute(path) else { throw fail("invalid_path", path) }
        if owner == geteuid() { try ensurePrivateDirectory(parent(path)) } else { try checkPrivateDirectory(parent(path), owner: owner) }
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw fail(errno == ELOOP ? "symlink" : (errno == ENOENT ? "not_found" : "open_failed"), path) }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0 else { throw fail("stat_failed", path) }
        guard (st.st_mode & S_IFMT) == S_IFREG else { throw fail("not_regular", path) }
        guard st.st_uid == owner else { throw fail("wrong_owner", path) }
        guard (st.st_mode & 0o077) == 0 else { throw fail("insecure_mode", path) }
        guard st.st_nlink == 1 else { throw fail("unexpected_links", path) }
        guard st.st_size >= 0, st.st_size <= off_t(maxBytes) else { throw fail("too_large", path) }
        let total = Int(st.st_size)
        var out = [UInt8](repeating: 0, count: total)
        var off = 0
        while off < total {
            let start = off
            let n = out.withUnsafeMutableBytes { pread(fd, $0.baseAddress! + start, total - start, off_t(start)) }
            if n < 0, errno == EINTR { continue }
            guard n > 0 else { throw fail("read_failed", path) }
            off += n
        }
        return Data(out)
    }

    /// Writes via an exclusive 0600 temporary file in the same private directory,
    /// fsyncs it, renames it over the target atomically (replacing a symlink
    /// rather than following it), then fsyncs the directory.
    public static func writeAtomically(_ data: Data, to path: String) throws {
        guard validAbsolute(path) else { throw fail("invalid_path", path) }
        let dir = parent(path)
        try ensurePrivateDirectory(dir)
        let tmp = dir + "/.tmp-" + UUID().uuidString
        let fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw fail("tmp_create_failed", path) }
        var ok = false
        defer {
            if !ok { unlink(tmp) }
        }
        let bytes = [UInt8](data)
        var off = 0
        while off < bytes.count {
            let n = bytes.withUnsafeBytes { write(fd, $0.baseAddress! + off, bytes.count - off) }
            if n < 0, errno == EINTR { continue }
            guard n > 0 else {
                close(fd)
                throw fail("write_failed", path)
            }
            off += n
        }
        guard fchmod(fd, 0o600) == 0, fcntl(fd, F_FULLFSYNC) != -1 || fsync(fd) == 0 else {
            close(fd)
            throw fail("sync_failed", path)
        }
        close(fd)
        guard rename(tmp, path) == 0 else { throw fail("rename_failed", path) }
        ok = true
        let dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if dfd >= 0 {
            _ = fsync(dfd)
            close(dfd)
        }
    }

    public static func remove(_ path: String) throws {
        guard validAbsolute(path) else { throw fail("invalid_path", path) }
        try ensurePrivateDirectory(parent(path))
        if unlink(path) != 0, errno != ENOENT { throw fail("unlink_failed", path) }
    }
}
