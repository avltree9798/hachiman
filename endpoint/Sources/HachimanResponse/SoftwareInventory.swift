import Foundation
import HachimanDomain
import Security

/// Installed applications: name, bundle ID, version, signer, signature status and
/// notarization. Bounded; strings are sent once in a table (like the process list).
public enum SoftwareInventory {
    public static let defaultRoots = ["/Applications", "/Applications/Utilities"]
    static let maxApps = 1500
    static let maxBytes = 240 * 1024

    public static func collect(roots: [String] = defaultRoots) -> JSONValue {
        var strings: [String] = []
        var index: [String: Int] = [:]
        func intern(_ s: String?) -> JSONValue {
            guard let s else { return .int(-1) }
            let v = String(s.prefix(512))
            if let i = index[v] { return .int(Int64(i)) }
            index[v] = strings.count
            strings.append(v)
            return .int(Int64(strings.count - 1))
        }
        var rows: [JSONValue] = []
        var bytes = 0
        var truncated = false
        outer: for root in roots {
            let names = ((try? FileManager.default.contentsOfDirectory(atPath: root)) ?? []).filter { $0.hasSuffix(".app") }.sorted()
            for name in names {
                let path = root + "/" + name
                let info = NSDictionary(contentsOfFile: path + "/Contents/Info.plist") as? [String: Any] ?? [:]
                let display = (info["CFBundleDisplayName"] as? String) ?? (info["CFBundleName"] as? String) ?? String(name.dropLast(4))
                let sig = PersistenceInventory.signature(path)
                let row: JSONValue = .array([
                    intern(display), intern(info["CFBundleIdentifier"] as? String),
                    intern((info["CFBundleShortVersionString"] as? String) ?? (info["CFBundleVersion"] as? String)),
                    intern(path), intern(sig.1), intern(sig.0), .bool(sig.0 == "apple" || (sig.0 == "valid" && notarized(path))),
                ])
                bytes += row.canonicalData().count + 32
                if rows.count >= maxApps || bytes > maxBytes { truncated = true; break outer }
                rows.append(row)
            }
        }
        return [
            "captured_at": .string(UTCTimestamp.format(micros: UTCTimestamp.micros(Date()))),
            "columns": ["name", "bundle_id", "version", "path", "team_id", "signature", "notarized"],
            "strings": .array(strings.map { .string($0) }), "apps": .array(rows), "truncated": .bool(truncated),
        ]
    }

    /// True if the app satisfies Apple's "notarized" requirement (stapled or cached ticket; no network wait).
    static func notarized(_ path: String) -> Bool {
        var code: SecStaticCode?
        var req: SecRequirement?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
            SecRequirementCreateWithString("notarized" as CFString, [], &req) == errSecSuccess, let req
        else { return false }
        // kSecCSNoNetworkAccess (CSCommon.h, 1 << 29): never block on an online ticket check.
        let noNetwork = SecCSFlags(rawValue: 1 << 29)
        return SecStaticCodeCheckValidity(code, noNetwork, req) == errSecSuccess
    }
}
