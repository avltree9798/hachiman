import CryptoKit
import Darwin
import Foundation
import HachimanDomain
import Security

/// One launchd persistence item and the signature status of the program it runs.
public struct PersistenceItem: Codable, Sendable, Equatable {
    public let plistPath: String
    public let type: String  // launch_daemon | launch_agent | user_launch_agent
    public let label: String?
    public let executablePath: String?
    public let signatureStatus: String  // apple | valid | adhoc | unsigned | invalid | missing | unknown
    public let teamID: String?
    public let plistSHA256: String
    public var executableSHA256: String? = nil

    public init(plistPath: String, type: String, label: String?, executablePath: String?, signatureStatus: String, teamID: String?, plistSHA256: String,
                executableSHA256: String? = nil) {
        self.executableSHA256 = executableSHA256
        self.plistPath = plistPath
        self.type = type
        self.label = label
        self.executablePath = executablePath
        self.signatureStatus = signatureStatus
        self.teamID = teamID
        self.plistSHA256 = plistSHA256
    }
}

/// Snapshot of launchd persistence. Read as root so every user's LaunchAgents are
/// visible; plist reads are bounded and never follow symlinks.
public enum PersistenceInventory {
    static let maxItems = 2000
    static let maxPlistBytes = 512 * 1024

    public static func defaultRoots() -> [(String, String)] {
        var roots = [("/Library/LaunchDaemons", "launch_daemon"), ("/Library/LaunchAgents", "launch_agent")]
        let users = (try? FileManager.default.contentsOfDirectory(atPath: "/Users")) ?? []
        for u in users.sorted() where !u.hasPrefix(".") && u != "Shared" {
            roots.append(("/Users/\(u)/Library/LaunchAgents", "user_launch_agent"))
        }
        return roots
    }

    public static func collect(roots: [(String, String)] = defaultRoots()) -> [PersistenceItem] {
        var out: [PersistenceItem] = []
        for (dir, type) in roots {
            let names = ((try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []).filter { $0.hasSuffix(".plist") }.sorted()
            for name in names where out.count < maxItems {
                let path = dir + "/" + name
                guard let data = readRegularFile(path) else { continue }
                guard let plist = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any] else { continue }
                let program = (plist["Program"] as? String) ?? (plist["ProgramArguments"] as? [Any])?.first as? String
                let sig = program.map(signature) ?? ("unknown", nil)
                out.append(PersistenceItem(plistPath: path, type: type, label: (plist["Label"] as? String).map { String($0.prefix(256)) },
                                           executablePath: program.map { String($0.prefix(1024)) }, signatureStatus: sig.0, teamID: sig.1,
                                           plistSHA256: sha256(data), executableSHA256: program.flatMap(Containment.sha256(path:))))
            }
        }
        return out
    }

    static func readRegularFile(_ path: String) -> Data? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size > 0, st.st_size <= off_t(maxPlistBytes) else { return nil }
        return FileHandle(fileDescriptor: fd).readData(ofLength: Int(st.st_size))
    }

    static func sha256(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }

    /// apple | valid (team-signed) | adhoc | unsigned | invalid | missing
    public static func signature(_ path: String) -> (String, String?) {
        guard FileManager.default.fileExists(atPath: path) else { return ("missing", nil) }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else { return ("invalid", nil) }
        var info: CFDictionary?
        let infoStatus = SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
        let dict = (info as? [String: Any]) ?? [:]
        if infoStatus != errSecSuccess || dict[kSecCodeInfoIdentifier as String] == nil { return ("unsigned", nil) }
        let flags = (dict[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        if flags & 0x0002 != 0 { return ("adhoc", nil) }  // kSecCodeSignatureAdhoc
        guard SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: 0), nil) == errSecSuccess else { return ("invalid", nil) }
        if ((dict[kSecCodeInfoPlatformIdentifier as String] as? NSNumber)?.intValue ?? 0) != 0 { return ("apple", nil) }
        return ("valid", dict[kSecCodeInfoTeamIdentifier as String] as? String)
    }

    public static func encode(_ items: [PersistenceItem]) throws -> JSONValue {
        try StrictJSON.parse(JSONEncoder().encode(items), maxBytes: 4 * 1024 * 1024)
    }

    public static func decode(_ v: JSONValue) throws -> [PersistenceItem] {
        try JSONDecoder().decode([PersistenceItem].self, from: v.canonicalData())
    }
}
