import Darwin
import Foundation
import HachimanDomain

/// Private application-support location for the daemon database (REQ-EPT-027).
public struct StoreLocation: Sendable {
    public let directory: String
    public var databasePath: String { directory + "/hachiman.sqlite" }

    public init(directory: String) { self.directory = directory }

    /// Production default; the installer pre-creates it owned by the service account.
    public static let daemonDefault = StoreLocation(directory: "/Library/Application Support/Hachiman/daemon")

    func prepare() throws {
        do { try PrivateFiles.ensurePrivateDirectory(directory) } catch { throw StoreError.unsafeLocation(String(describing: error)) }
        for suffix in ["", "-wal", "-shm"] {
            let p = databasePath + suffix
            var st = stat()
            if lstat(p, &st) == 0 {
                guard (st.st_mode & S_IFMT) == S_IFREG, st.st_uid == geteuid(), st.st_nlink == 1 else {
                    throw StoreError.unsafeLocation("unexpected file type, owner or links: \(p)")
                }
                chmod(p, 0o600)
            }
        }
        umask(0o077)  // new WAL/SHM files are created private
    }

    func verifyDatabaseFiles() throws {
        for suffix in ["", "-wal", "-shm"] {
            let p = databasePath + suffix
            var st = stat()
            if lstat(p, &st) == 0, (st.st_mode & 0o077) != 0 || (st.st_mode & S_IFMT) != S_IFREG {
                throw StoreError.unsafeLocation("database file is not private: \(p)")
            }
        }
    }
}
