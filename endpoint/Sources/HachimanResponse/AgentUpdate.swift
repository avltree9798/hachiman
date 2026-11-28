import Foundation
import HachimanCrypto
import Security

/// Self-update of the Mac agent, run by the root responder for a verified
/// `update_agent` command. The console only says which release to fetch; the Mac
/// decides whether to trust it. Every check must pass or nothing changes:
///   1. strictly newer than the running version (no downgrade to an older, signed build);
///   2. the download is exactly the size and SHA-256 the signed command names;
///   3. the archive holds exactly the agent's four files, as regular files;
///   4. each binary passes a strict code-signing check against this Mac's pinned
///      identity (Apple-issued certificate, this Team ID, the component's identifier),
///      and its signed, embedded version equals the release version;
///   5. the rule bundle matches the hash the new daemon's signed Info.plist pins.
/// So someone who controls the console can at most offer a genuine, newer build.
public struct AgentUpdater: Sendable {
    public struct Layout: Sendable {
        public var binDirectory = "/Library/Application Support/Hachiman/bin"
        public var ctlPath = "/usr/local/bin/hachimanctl"
        public var rulesPath = "/Library/Application Support/Hachiman/rules/endpoint-rules.json"
        public var stagingDirectory: String
        public init(stagingDirectory: String) { self.stagingDirectory = stagingDirectory }
    }

    static let identifiers = ["hachimand": "uk.co.avltree9798.hachiman.daemon", "hachiman-responder": "uk.co.avltree9798.hachiman.responder",
                              "hachimanctl": "uk.co.avltree9798.hachiman.ctl"]
    public static let rulesFile = "endpoint-rules.json"
    public static let expectedEntries: Set<String> = Set(identifiers.keys).union([rulesFile])

    public typealias Download = @Sendable (_ url: URL, _ maxBytes: Int) throws -> Data
    /// Returns the binary's signed, embedded Info.plist when it satisfies `requirement` strictly, else nil.
    public typealias SignatureCheck = @Sendable (_ path: String, _ requirement: String) -> [String: Any]?

    let teamID: String
    let currentVersion: String
    let layout: Layout
    let download: Download
    let signature: SignatureCheck
    let setOwner: Bool

    public init(teamID: String, currentVersion: String, layout: Layout, download: @escaping Download = AgentUpdater.httpsDownload,
                signature: @escaping SignatureCheck = AgentUpdater.codeSignature, setOwner: Bool = true) {
        self.teamID = teamID
        self.currentVersion = currentVersion
        self.layout = layout
        self.download = download
        self.signature = signature
        self.setOwner = setOwner
    }

    static func numbers(_ v: String) -> [Int]? {
        let p = v.split(separator: ".").compactMap { Int($0) }
        return p.count == 3 ? p : nil
    }
    public static func isNewer(_ a: String, than b: String) -> Bool {
        guard let x = numbers(a), let y = numbers(b) else { return false }
        return x.lexicographicallyPrecedes(y) == false && x != y
    }

    func requirement(_ identifier: String) -> String {
        #"anchor apple generic and identifier ""# + identifier + #"" and certificate leaf[subject.OU] = ""# + teamID + #"""#
    }

    /// Verifies and installs. Returns a short description; throws ResponseFailure on any refusal.
    public func run(version: String, url: String, sha256: String, size: Int) throws -> String {
        guard Self.isNewer(version, than: currentVersion) else { throw ResponseFailure.updateNotNewer }
        guard let u = URL(string: url) else { throw ResponseFailure.updateDownloadFailed }
        let archive: Data
        do { archive = try download(u, size) } catch { throw ResponseFailure.updateDownloadFailed }
        guard archive.count == size, Digests.sha256Hex(archive) == sha256 else { throw ResponseFailure.updateDigestMismatch }

        let stage = layout.stagingDirectory + "/" + version
        try? FileManager.default.removeItem(atPath: stage)
        guard mkdir(stage, 0o700) == 0 else { throw ResponseFailure.ioError }
        defer { try? FileManager.default.removeItem(atPath: stage) }
        let archivePath = stage + "/agent.tar.gz"
        guard FileManager.default.createFile(atPath: archivePath, contents: archive, attributes: [.posixPermissions: 0o600]) else { throw ResponseFailure.ioError }

        // List first: exactly the four expected names, nothing else (no paths, no directories).
        guard let listing = Self.tar(["-tzf", archivePath]) else { throw ResponseFailure.updateBadArchive }
        let names = listing.split(separator: "\n").map(String.init)
        guard names.count == Self.expectedEntries.count, Set(names) == Self.expectedEntries else { throw ResponseFailure.updateBadArchive }
        let out = stage + "/files"
        guard mkdir(out, 0o700) == 0, Self.tar(["-xzf", archivePath, "-C", out, "--no-same-owner"]) != nil else { throw ResponseFailure.updateBadArchive }
        for n in Self.expectedEntries {
            var st = stat()
            guard lstat(out + "/" + n, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_nlink == 1 else { throw ResponseFailure.updateBadArchive }
        }

        var daemonPlist: [String: Any] = [:]
        for (file, identifier) in Self.identifiers {
            guard let plist = signature(out + "/" + file, requirement(identifier)) else { throw ResponseFailure.updateSignatureInvalid }
            guard plist["CFBundleShortVersionString"] as? String == version, plist["HachimanTeamID"] as? String == teamID else {
                throw ResponseFailure.updateVersionMismatch
            }
            if file == "hachimand" { daemonPlist = plist }
        }
        guard let rules = FileManager.default.contents(atPath: out + "/" + Self.rulesFile),
            let pinned = daemonPlist["HachimanRulesSHA256"] as? String, Digests.sha256Hex(rules) == pinned
        else { throw ResponseFailure.updateRulesMismatch }

        // Install: keep the previous files for manual rollback, then atomic renames.
        let backup = layout.binDirectory + "/previous"
        try? FileManager.default.createDirectory(atPath: backup, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let targets: [(String, String, mode_t)] = [
            ("hachiman-responder", layout.binDirectory + "/hachiman-responder", 0o755), ("hachimanctl", layout.ctlPath, 0o755),
            (Self.rulesFile, layout.rulesPath, 0o644), ("hachimand", layout.binDirectory + "/hachimand", 0o755),
        ]
        for (file, dest, mode) in targets {
            let name = (dest as NSString).lastPathComponent
            if FileManager.default.fileExists(atPath: dest) {
                try? FileManager.default.removeItem(atPath: backup + "/" + name)
                try? FileManager.default.copyItem(atPath: dest, toPath: backup + "/" + name)
            }
            let tmp = dest + ".new"
            try? FileManager.default.removeItem(atPath: tmp)
            do { try FileManager.default.copyItem(atPath: out + "/" + file, toPath: tmp) } catch { throw ResponseFailure.updateInstallFailed }
            guard chmod(tmp, mode) == 0, !setOwner || chown(tmp, 0, 0) == 0, rename(tmp, dest) == 0 else {
                unlink(tmp)
                throw ResponseFailure.updateInstallFailed
            }
        }
        return "updated \(currentVersion) -> \(version); restarting the agent"
    }

    static func tar(_ args: [String]) -> String? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return p.terminationStatus == 0 && data.count <= 64 * 1024 ? String(decoding: data, as: UTF8.self) : nil
    }

    /// Strict static code-signing validation (all architectures) against `requirement`,
    /// then the signed Info.plist embedded in the binary.
    public static let codeSignature: SignatureCheck = { path, requirement in
        var code: SecStaticCode?
        var req: SecRequirement?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
            SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req
        else { return nil }
        let flags = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode)
        guard SecStaticCodeCheckValidity(code, flags, req) == errSecSuccess else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
            let dict = info as? [String: Any], let plist = dict[kSecCodeInfoPList as String] as? [String: Any]
        else { return nil }
        return plist
    }

    /// HTTPS download that only follows redirects to GitHub's release hosts, capped at `maxBytes`.
    public static let httpsDownload: Download = { url, maxBytes in
        let guardrail = ReleaseRedirects()
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 60
        cfg.timeoutIntervalForResource = 300
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv12
        let session = URLSession(configuration: cfg, delegate: guardrail, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let box = DownloadBox()
        let sem = DispatchSemaphore(value: 0)
        session.dataTask(with: url) { data, resp, _ in
            if let http = resp as? HTTPURLResponse, http.statusCode == 200, let data, data.count <= maxBytes { box.set(data) }
            sem.signal()
        }.resume()
        guard sem.wait(timeout: .now() + 310) == .success, let data = box.value else { throw ResponseFailure.updateDownloadFailed }
        return data
    }
}

final class ReleaseRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    static let hosts: Set<String> = ["github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"]
    func urlSession(_ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection r: HTTPURLResponse, newRequest: URLRequest,
                    completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        guard let u = newRequest.url, u.scheme == "https", let h = u.host, Self.hosts.contains(h) else { return completionHandler(nil) }
        completionHandler(newRequest)
    }
}

final class DownloadBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data: Data?
    func set(_ d: Data) { lock.withLock { data = d } }
    var value: Data? { lock.withLock { data } }
}
