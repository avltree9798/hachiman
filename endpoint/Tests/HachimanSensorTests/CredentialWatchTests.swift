#if os(macOS)
import Testing
@testable import HachimanSensor

@Suite("Credential-store watch paths")
struct CredentialWatchTests {
    static let tree: [String: [String]] = [
        "/Users": ["a", "Shared", ".localized", "Guest"],
        "/Users/a/Library/Application Support/Google/Chrome": ["Default", "Profile 2", "Crashpad", "Local State"],
        "/Users/a/Library/Application Support/Firefox/Profiles": ["x1.default-release", ".DS_Store"],
    ]
    static func list(_ p: String) -> [String] { tree[p] ?? [] }

    @Test func watchesEachRealBrowserProfileAndNothingElseInTheBrowserFolder() {
        let t = CredentialPaths.all(list: Self.list)
        let chrome = "/Users/a/Library/Application Support/Google/Chrome"
        #expect(t.contains("\(chrome)/Default/Login Data") && t.contains("\(chrome)/Profile 2/Network/Cookies"))
        #expect(t.contains("\(chrome)/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn"))
        #expect(!t.contains { $0.hasPrefix("\(chrome)/Crashpad") || $0.hasPrefix("\(chrome)/Local State") })
        #expect(t.contains("/Users/a/Library/Application Support/Firefox/Profiles/x1.default-release/key4.db"))
        #expect(!t.contains { $0.contains(".DS_Store") })
        // Browsers that aren't installed add nothing; fixed paths are always watched.
        #expect(!t.contains { $0.contains("Brave-Browser") })
        #expect(t.contains("/Users/a/Library/Keychains/") && t.contains("/Users/a/.ssh/id_"))
    }

    @Test func coversOnlyRealUsers() {
        #expect(CredentialPaths.homes(list: Self.list) == ["/Users/a"])
        #expect(!CredentialPaths.all(list: Self.list).contains { $0.hasPrefix("/Users/Shared") || $0.hasPrefix("/Users/Guest") })
    }

    @Test func neverWatchesABroadPrefix() {
        // A short prefix would deliver ordinary file opens; every target sits deep in a home folder.
        for t in CredentialPaths.all(list: Self.list) {
            #expect(t.hasPrefix("/Users/a/") && t.split(separator: "/").count >= 4, "\(t)")
        }
    }
}
#endif
