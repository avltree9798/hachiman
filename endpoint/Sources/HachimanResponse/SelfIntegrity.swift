import CryptoKit
import Foundation
import Security

/// Checks that Hachiman's own pieces are what we shipped: each binary satisfies its
/// pinned code-signing requirement (team + identifier), and the rule bundle matches
/// the hash embedded at build time. Returns stable failure codes (empty = intact).
public enum SelfIntegrity {
    public static func check(binaries: [(path: String, requirement: String)], rulesPath: String, expectedRulesSHA256: String?) -> [String] {
        var failures: [String] = []
        for (path, requirement) in binaries {
            let name = (path as NSString).lastPathComponent
            guard FileManager.default.fileExists(atPath: path) else { failures.append("binary_missing:\(name)"); continue }
            var code: SecStaticCode?
            var req: SecRequirement?
            guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
                SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req,
                SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures), req) == errSecSuccess
            else { failures.append("signature_invalid:\(name)"); continue }
        }
        if let expected = expectedRulesSHA256 {
            let actual = FileManager.default.contents(atPath: rulesPath).map { SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined() }
            if actual != expected { failures.append("rules_modified") }
        }
        return failures
    }

    /// The running process itself satisfies `requirement` (dynamic check: the code in memory, not just on disk).
    public static func selfValid(requirement: String) -> Bool {
        var me: SecCode?
        var req: SecRequirement?
        guard SecCodeCopySelf([], &me) == errSecSuccess, let me,
            SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req
        else { return false }
        return SecCodeCheckValidity(me, [], req) == errSecSuccess
    }
}
