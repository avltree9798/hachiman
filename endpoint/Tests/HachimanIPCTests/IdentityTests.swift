import Foundation
import Testing
@testable import HachimanIPC

private let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
private func text(_ rel: String) throws -> String { try String(contentsOf: root.appending(path: rel), encoding: .utf8) }

@Suite("Single source of truth for bundle identifiers")
struct IdentityTests {
    @Test func identifiersUseTheTeamOwnedPrefix() {
        #expect(HachimanIdentity.prefix == "uk.co.avltree9798.hachiman")
        for id in [HachimanIdentity.app, .init(HachimanIdentity.sensor), HachimanIdentity.daemon, HachimanIdentity.ctl,
                   HachimanIdentity.companion, HachimanIdentity.companionShare] {
            #expect(id.hasPrefix(HachimanIdentity.prefix + "."))
        }
        #expect(XPCServices.ui == HachimanIdentity.daemon + ".ui")
        #expect(XPCServices.sensor == HachimanIdentity.daemon + ".sensor")
    }

    @Test func xcodeSpecsAgree() throws {
        let mac = try text("project-macos.yml"), ios = try text("project-ios.yml")
        #expect(mac.contains("PRODUCT_BUNDLE_IDENTIFIER: \(HachimanIdentity.app)\n"))
        #expect(mac.contains("PRODUCT_BUNDLE_IDENTIFIER: \(HachimanIdentity.sensor)\n"))
        #expect(ios.contains("PRODUCT_BUNDLE_IDENTIFIER: \(HachimanIdentity.companion)\n"))
        #expect(ios.contains("PRODUCT_BUNDLE_IDENTIFIER: \(HachimanIdentity.companionShare)\n"))
    }

    @Test func embeddedPlistsLaunchdAndProfilesAgree() throws {
        #expect(try text("Config/Embedded/cli-Info.plist").contains("<string>\(HachimanIdentity.ctl)</string>"))
        #expect(try text("Config/Embedded/daemon-Info.plist").contains("<string>\(HachimanIdentity.daemon)</string>"))
        let launchd = try text("Installer/\(HachimanIdentity.daemon).plist")
        #expect(launchd.contains("<string>\(HachimanIdentity.daemon)</string>"))
        #expect(launchd.contains("<key>\(XPCServices.ui)</key>") && launchd.contains("<key>\(XPCServices.sensor)</key>"))
        #expect(try text("Installer/profiles/hachiman-pppc.mobileconfig").contains("identifier \"\(HachimanIdentity.sensor)\""))
        #expect(try text("Installer/profiles/hachiman-system-extension.mobileconfig").contains("<string>\(HachimanIdentity.sensor)</string>"))
    }

    @Test func noLegacyIdentifiersRemain() throws {
        for f in ["project-macos.yml", "project-ios.yml", "Installer/profiles/hachiman-pppc.mobileconfig",
                  "Installer/profiles/hachiman-system-extension.mobileconfig", "Apps/HachimanApp/HachimanApp.swift",
                  "Sources/HachimanDaemonCore/DaemonRuntime.swift", "Sources/HachimanSync/Sync.swift"] {
            #expect(!(try text(f)).contains("com.hachiman"), "\(f)")
        }
    }
}

@Suite("System extension packaging (regressions only visible on a real Mac)")
struct SystemExtensionPackagingTests {
    /// The `targets:` block for one target, as raw spec text.
    func target(_ name: String, in spec: String) -> String {
        let lines = spec.components(separatedBy: "\n")
        guard let start = lines.firstIndex(of: "  \(name):") else { return "" }
        let rest = lines[(start + 1)...].prefix { $0.hasPrefix("    ") || $0.isEmpty }
        return rest.joined(separator: "\n")
    }

    @Test func extensionBundlesAreNamedAfterTheirIdentifiers() throws {
        let mac = try text("project-macos.yml")
        for t in ["HachimanSensorExtension", "HachimanNetworkFilter"] {
            let block = target(t, in: mac)
            #expect(block.contains("type: system-extension"), "\(t)")
            #expect(block.contains("PRODUCT_NAME: $(PRODUCT_BUNDLE_IDENTIFIER)"), "\(t): activation can't find a misnamed bundle")
        }
    }

    @Test func networkFilterDeclaresItsProviderAndServiceInTheSpec() throws {
        // XcodeGen overwrites a plist/entitlements file whose spec has no `properties`,
        // so every key must live in the spec.
        let block = target("HachimanNetworkFilter", in: try text("project-macos.yml"))
        #expect(block.contains("NEMachServiceName: $(TeamIdentifierPrefix)\(HachimanIdentity.netfilter).xpc"))
        #expect(block.contains("com.apple.networkextension.filter-data: $(PRODUCT_MODULE_NAME).FilterDataProvider"))
        #expect(block.contains("content-filter-provider-systemextension"))
        #expect(block.contains("com.apple.security.application-groups: [$(TeamIdentifierPrefix)\(HachimanIdentity.prefix)]"))
        #expect(HachimanIdentity.privilegedService(teamID: "W6RB25ZNB7", component: HachimanIdentity.netfilter)
            .hasPrefix("W6RB25ZNB7.\(HachimanIdentity.prefix)"))  // NE service names must sit under the app group
    }

    @Test func sensorIsAnEndpointSecurityExtensionThatServesNothing() throws {
        // sysextd only classes a system extension as Endpoint Security if it declares this key
        // ("does not belong to any extension categories" otherwise), with package type SYSX.
        let block = target("HachimanSensorExtension", in: try text("project-macos.yml"))
        #expect(block.contains("NSEndpointSecurityMachServiceName: $(TeamIdentifierPrefix)\(HachimanIdentity.prefix).sensor.xpc"))
        #expect(block.contains("CFBundlePackageType: SYSX"))
        // Least privilege: the sensor only observes and never listens. Response runs in hachiman-responder.
        #expect(!(try text("Apps/HachimanSensorExtension/main.swift")).contains("NSXPCListener"))
    }
}
