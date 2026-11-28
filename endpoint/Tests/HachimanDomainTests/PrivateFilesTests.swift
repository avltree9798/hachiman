import Darwin
import Foundation
import Testing
@testable import HachimanDomain

private func tempRoot() -> String {
    var t = Array((NSTemporaryDirectory() + "hachiman-pf-XXXXXX").utf8CString)
    let p = t.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress!) }!
    var r = [CChar](repeating: 0, count: Int(PATH_MAX))
    return String(cString: realpath(p, &r)!)
}

private func mode(_ p: String) -> mode_t {
    var st = stat()
    lstat(p, &st)
    return st.st_mode & 0o7777
}

@Suite("Private files (REQ-EPT-032)")
struct PrivateFilesTests {
    @Test func createsPrivateDirectoryAndWritesAtomically() throws {
        let root = tempRoot()
        let dir = root + "/svc"
        try PrivateFiles.ensurePrivateDirectory(dir)
        #expect(mode(dir) == 0o700)
        try PrivateFiles.writeAtomically(Data("secret-1".utf8), to: dir + "/credential")
        #expect(mode(dir + "/credential") == 0o600)
        #expect(try PrivateFiles.readPrivate(dir + "/credential", maxBytes: 1024) == Data("secret-1".utf8))
        try PrivateFiles.writeAtomically(Data("secret-2".utf8), to: dir + "/credential")
        #expect(try PrivateFiles.readPrivate(dir + "/credential", maxBytes: 1024) == Data("secret-2".utf8))
        // No temp files left behind.
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir) == ["credential"])
    }

    @Test func rejectsGroupOrWorldAccessibleDirectory() throws {
        let root = tempRoot()
        let dir = root + "/svc"
        mkdir(dir, 0o755)
        chmod(dir, 0o755)
        #expect(throws: PrivateFiles.Error.self) { try PrivateFiles.ensurePrivateDirectory(dir) }
    }

    @Test func rejectsSymlinkedDirectoryOrFile() throws {
        let root = tempRoot()
        mkdir(root + "/real", 0o700)
        symlink(root + "/real", root + "/link")
        #expect(throws: PrivateFiles.Error.self) { try PrivateFiles.ensurePrivateDirectory(root + "/link") }
        try PrivateFiles.ensurePrivateDirectory(root + "/real")
        FileManager.default.createFile(atPath: root + "/elsewhere", contents: Data("x".utf8), attributes: [.posixPermissions: 0o600])
        symlink(root + "/elsewhere", root + "/real/credential")
        #expect(throws: PrivateFiles.Error.self) { try PrivateFiles.readPrivate(root + "/real/credential", maxBytes: 64) }
        // Writing replaces the link atomically instead of following it.
        try PrivateFiles.writeAtomically(Data("new".utf8), to: root + "/real/credential")
        #expect(try String(contentsOfFile: root + "/elsewhere", encoding: .utf8) == "x")
    }

    @Test func rejectsHardLinkedOrLooseModeFile() throws {
        let root = tempRoot()
        let dir = root + "/svc"
        try PrivateFiles.ensurePrivateDirectory(dir)
        try PrivateFiles.writeAtomically(Data("s".utf8), to: dir + "/credential")
        link(dir + "/credential", root + "/stolen")
        #expect(throws: PrivateFiles.Error.self) { try PrivateFiles.readPrivate(dir + "/credential", maxBytes: 64) }
        unlink(root + "/stolen")
        chmod(dir + "/credential", 0o644)
        #expect(throws: PrivateFiles.Error.self) { try PrivateFiles.readPrivate(dir + "/credential", maxBytes: 64) }
    }

    @Test func boundsReadSize() throws {
        let root = tempRoot()
        let dir = root + "/svc"
        try PrivateFiles.ensurePrivateDirectory(dir)
        try PrivateFiles.writeAtomically(Data(repeating: 1, count: 100), to: dir + "/f")
        #expect(throws: PrivateFiles.Error.self) { try PrivateFiles.readPrivate(dir + "/f", maxBytes: 10) }
    }

    @Test func removeDeletesFile() throws {
        let root = tempRoot()
        let dir = root + "/svc"
        try PrivateFiles.ensurePrivateDirectory(dir)
        try PrivateFiles.writeAtomically(Data("s".utf8), to: dir + "/credential")
        try PrivateFiles.remove(dir + "/credential")
        #expect(!FileManager.default.fileExists(atPath: dir + "/credential"))
    }

    @Test func readingAnotherAccountsFileRequiresNamingThatOwner() throws {
        let dir = tempRoot() + "/svc"
        try PrivateFiles.ensurePrivateDirectory(dir)
        try PrivateFiles.writeAtomically(Data("cred".utf8), to: dir + "/credential")
        // The expected owner is explicit: a file owned by someone else is refused...
        #expect(throws: PrivateFiles.Error.self) { try PrivateFiles.readPrivate(dir + "/credential", maxBytes: 64, owner: geteuid() + 1) }
        // ...and naming the right owner reads it, without creating or changing the directory.
        #expect(try PrivateFiles.readPrivate(dir + "/credential", maxBytes: 64, owner: geteuid()) == Data("cred".utf8))
        #expect(throws: PrivateFiles.Error.self) { try PrivateFiles.readPrivate(tempRoot() + "/absent/credential", maxBytes: 64, owner: geteuid() + 1) }
    }
}
