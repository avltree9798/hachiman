import Darwin
import Foundation
import Testing
import HachimanDomain
@testable import HachimanSensor

/// Real-filesystem tests. ES reports kernel-resolved paths, so the fixture
/// directory is canonicalised first (/var → /private/var on macOS).
struct TempDir: ~Copyable {
    let path: String
    init() {
        var template = Array((NSTemporaryDirectory() + "hachiman-hash-XXXXXX").utf8CString)
        let p = template.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress!) }!
        var resolved = [CChar](repeating: 0, count: Int(PATH_MAX))
        path = String(cString: realpath(p, &resolved)!)
    }
    func write(_ name: String, _ bytes: [UInt8], mode: mode_t = 0o755) -> String {
        let p = path + "/" + name
        FileManager.default.createFile(atPath: p, contents: Data(bytes))
        chmod(p, mode)
        return p
    }
    deinit { try? FileManager.default.removeItem(atPath: path) }
}

func identity(_ path: String) -> FileIdentity { FileIdentity.lstat(path)! }

@Suite("Executable SHA-256 enrichment (REQ-EPT-012/013a)")
struct ExecutableHasherTests {
    let hasher = ExecutableHasher(limits: .init(maxFileBytes: 1 << 20, chunkBytes: 4096, maxWallMicros: 5_000_000))

    @Test func hashesRegularFileWithMatchingIdentity() throws {
        let dir = TempDir()
        let p = dir.write("tool", Array("abc".utf8))
        let out = hasher.hash(path: p, observed: identity(p), isPlatformBinary: false)
        guard case let .verified(digest, _) = out else { Issue.record("expected verified, got \(out)"); return }
        #expect(digest.hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    @Test func multiChunkFile() throws {
        let dir = TempDir()
        let bytes = (0..<20_000).map { UInt8($0 % 251) }
        let p = dir.write("big", bytes)
        guard case let .verified(d, _) = hasher.hash(path: p, observed: identity(p), isPlatformBinary: false) else {
            Issue.record("not verified"); return
        }
        #expect(d.hex == Hex.encode(SHA256Reference.digest(bytes)))
    }

    @Test func rejectsSymlinkAsFinalComponent() {
        let dir = TempDir()
        let real = dir.write("real", [1, 2, 3])
        let link = dir.path + "/link"
        symlink(real, link)
        #expect(hasher.hash(path: link, observed: identity(real), isPlatformBinary: false) == .unavailable(.symlink))
    }

    @Test func rejectsSymlinkInIntermediateComponent() {
        let dir = TempDir()
        mkdir(dir.path + "/realdir", 0o700)
        let real = dir.path + "/realdir/tool"
        FileManager.default.createFile(atPath: real, contents: Data([1]))
        symlink(dir.path + "/realdir", dir.path + "/linkdir")
        let viaLink = dir.path + "/linkdir/tool"
        #expect(hasher.hash(path: viaLink, observed: identity(real), isPlatformBinary: false) == .unavailable(.pathMismatch))
    }

    @Test func rejectsReplacedFile() {
        let dir = TempDir()
        let p = dir.write("tool", [1, 2, 3])
        let observed = identity(p)
        unlink(p)
        _ = dir.write("tool", [9, 9, 9, 9])  // attacker swaps the file after exec
        #expect(hasher.hash(path: p, observed: observed, isPlatformBinary: false) == .unavailable(.identityMismatch))
    }

    @Test func rejectsModifiedFileEvenWithSameInode() {
        let dir = TempDir()
        let p = dir.write("tool", [1, 2, 3])
        let observed = identity(p)
        usleep(20_000)
        let fd = open(p, O_WRONLY | O_APPEND)
        _ = [UInt8(7)].withUnsafeBytes { write(fd, $0.baseAddress, 1) }
        close(fd)
        #expect(hasher.hash(path: p, observed: observed, isPlatformBinary: false) == .unavailable(.identityMismatch))
    }

    @Test func rejectsMissingDirectoryFifoAndOversize() {
        let dir = TempDir()
        #expect(hasher.hash(path: dir.path + "/nope", observed: nil, isPlatformBinary: false) == .unavailable(.notFound))
        #expect(hasher.hash(path: dir.path, observed: identity(dir.path), isPlatformBinary: false) == .unavailable(.notRegularFile))
        let fifo = dir.path + "/fifo"
        mkfifo(fifo, 0o600)
        #expect(hasher.hash(path: fifo, observed: identity(fifo), isPlatformBinary: false) == .unavailable(.notRegularFile))
        let big = dir.write("big", [UInt8](repeating: 0, count: (1 << 20) + 1))
        #expect(hasher.hash(path: big, observed: identity(big), isPlatformBinary: false) == .unavailable(.tooLarge))
    }

    @Test func rejectsNonCanonicalOrRelativePaths() {
        #expect(hasher.hash(path: "relative/tool", observed: nil, isPlatformBinary: false) == .unavailable(.invalidPath))
        #expect(hasher.hash(path: "/tmp/../etc/passwd", observed: nil, isPlatformBinary: false) == .unavailable(.invalidPath))
        #expect(hasher.hash(path: "/a\0b", observed: nil, isPlatformBinary: false) == .unavailable(.invalidPath))
    }

    @Test func permissionDeniedIsReportedNotGuessed() {
        guard getuid() != 0 else { return }  // root bypasses DAC
        let dir = TempDir()
        let p = dir.write("secret", [1], mode: 0o000)
        #expect(hasher.hash(path: p, observed: identity(p), isPlatformBinary: false) == .unavailable(.permissionDenied))
    }

    @Test func platformSkipRequiresBothPlatformIdentityAndSealedVolume() {
        // /bin/ls lives on the sealed system volume on stock macOS 26.
        let ls = "/bin/ls"
        if let id = FileIdentity.lstat(ls), ExecutableHasher.isOnSealedSystemVolume(path: ls) {
            #expect(hasher.hash(path: ls, observed: id, isPlatformBinary: true) == .skippedPlatformBinary)
            // Same file without verified platform identity is hashed normally.
            if case .verified = hasher.hash(path: ls, observed: id, isPlatformBinary: false) {} else { Issue.record("expected hash") }
        }
        // Misleading path-like name on a writable volume claiming platform identity: hashed, never skipped.
        let dir = TempDir()
        let fake = dir.write("ls", [1, 2])
        if case .verified = hasher.hash(path: fake, observed: identity(fake), isPlatformBinary: true) {} else { Issue.record("must hash") }
    }

    @Test func cacheHitStillRevalidatesCurrentIdentity() {
        let dir = TempDir()
        let cache = HashCache(capacity: 4)
        let p = dir.write("tool", [1, 2, 3])
        let id = identity(p)
        guard case .verified = hasher.hash(path: p, observed: id, isPlatformBinary: false, cache: cache) else { Issue.record("x"); return }
        #expect(cache.count == 1)
        guard case .verified = hasher.hash(path: p, observed: id, isPlatformBinary: false, cache: cache) else { Issue.record("x"); return }
        #expect(cache.hits == 1)
        unlink(p)
        _ = dir.write("tool", [4, 5, 6])
        // Stale observed identity: the cache must not answer for a replaced file.
        #expect(hasher.hash(path: p, observed: id, isPlatformBinary: false, cache: cache) == .unavailable(.identityMismatch))
    }

    @Test func cacheIsBoundedLRU() {
        let cache = HashCache(capacity: 2)
        let a = FileIdentity(device: 1, inode: 1, size: 1, mtimeNanos: 1, ctimeNanos: 1, mode: 0o100755)
        let b = FileIdentity(device: 1, inode: 2, size: 1, mtimeNanos: 1, ctimeNanos: 1, mode: 0o100755)
        let c = FileIdentity(device: 1, inode: 3, size: 1, mtimeNanos: 1, ctimeNanos: 1, mode: 0o100755)
        let d = SHA256Digest(hex: String(repeating: "1", count: 64))!
        cache.insert(a, d); cache.insert(b, d)
        _ = cache.lookup(a)
        cache.insert(c, d)
        #expect(cache.lookup(b) == nil && cache.lookup(a) != nil && cache.lookup(c) != nil)
    }
}

/// Independent reference implementation via CommonCrypto for cross-checking.
import CommonCrypto
enum SHA256Reference {
    static func digest(_ bytes: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        _ = CC_SHA256(bytes, CC_LONG(bytes.count), &out)
        return out
    }
}
