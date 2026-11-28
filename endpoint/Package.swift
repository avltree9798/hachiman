// swift-tools-version: 6.2
// Hachiman Endpoint shared Swift packages (section 4.1). Swift 6 language mode,
// strict concurrency, macOS/iOS 26.0 minimum (REQ-BLD-002).
import Foundation
import PackageDescription

let strict: [SwiftSetting] = [
    .swiftLanguageMode(.v6),
]

/// Embeds an Info.plist (carrying the build-time HachimanTeamID) into a
/// command-line executable, so Bundle.main.infoDictionary works without an app bundle.
func embeddedInfoPlist(_ name: String) -> [LinkerSetting] {
    // A local build (scripts/build-macos-local.sh) writes an untracked copy with the
    // signing Team ID to Config/Embedded/Local/. Without it the committed template
    // (empty HachimanTeamID) is embedded and XPC fails closed.
    let local = Context.packageDirectory + "/Config/Embedded/Local/\(name)-Info.plist"
    let path = FileManager.default.fileExists(atPath: local) ? local : Context.packageDirectory + "/Config/Embedded/\(name)-Info.plist"
    return [.unsafeFlags(["-Xlinker", "-sectcreate", "-Xlinker", "__TEXT", "-Xlinker", "__info_plist", "-Xlinker", path])]
}

let package = Package(
    name: "HachimanEndpoint",
    platforms: [.macOS("26.0"), .iOS("26.0")],
    products: [
        .library(name: "HachimanDomain", targets: ["HachimanDomain"]),
        .library(name: "HachimanRules", targets: ["HachimanRules"]),
        .library(name: "HachimanCrypto", targets: ["HachimanCrypto"]),
        .library(name: "HachimanPolicy", targets: ["HachimanPolicy"]),
        .library(name: "HachimanActions", targets: ["HachimanActions"]),
        .library(name: "HachimanResponse", targets: ["HachimanResponse"]),
        .library(name: "HachimanThreatIntel", targets: ["HachimanThreatIntel"]),
        .library(name: "HachimanNormalizer", targets: ["HachimanNormalizer"]),
        .library(name: "HachimanCorrelation", targets: ["HachimanCorrelation"]),
        .library(name: "HachimanStore", targets: ["HachimanStore"]),
        .library(name: "HachimanSync", targets: ["HachimanSync"]),
        .library(name: "HachimanPosture", targets: ["HachimanPosture"]),
        .library(name: "HachimanMobileThreat", targets: ["HachimanMobileThreat"]),
        .library(name: "HachimanNetwork", targets: ["HachimanNetwork"]),
        .library(name: "HachimanIPC", targets: ["HachimanIPC"]),
        .library(name: "HachimanSensor", targets: ["HachimanSensor"]),
        .library(name: "HachimanDaemonCore", targets: ["HachimanDaemonCore"]),
        .executable(name: "hachimand", targets: ["HachimanDaemon"]),
        .executable(name: "hachiman-responder", targets: ["HachimanResponder"]),
        .executable(name: "hachimanctl", targets: ["HachimanCLI"]),
    ],
    dependencies: [
        .package(url: "https://github.com/groue/GRDB.swift", exact: "7.11.1"),
    ],
    targets: [
        .target(name: "HachimanDomain", swiftSettings: strict),
        .target(name: "HachimanRules", dependencies: ["HachimanDomain"], swiftSettings: strict),
        .target(name: "HachimanCrypto", dependencies: ["HachimanDomain"], swiftSettings: strict),
        .target(name: "HachimanPolicy", dependencies: ["HachimanDomain", "HachimanCrypto"], swiftSettings: strict),
        .target(name: "HachimanLowLevel"),
        .target(name: "HachimanActions", dependencies: ["HachimanDomain", "HachimanCrypto"], swiftSettings: strict),
        .target(name: "HachimanResponse", dependencies: ["HachimanActions", "HachimanCrypto", "HachimanDomain", "HachimanIPC", "HachimanSync"], swiftSettings: strict),
        .target(name: "HachimanThreatIntel", dependencies: ["HachimanDomain", "HachimanCrypto"], swiftSettings: strict),
        .target(name: "HachimanNormalizer", dependencies: ["HachimanDomain"], swiftSettings: strict),
        .target(name: "HachimanCorrelation", dependencies: ["HachimanDomain"], swiftSettings: strict),
        .target(
            name: "HachimanStore",
            dependencies: ["HachimanDomain", "HachimanCrypto", .product(name: "GRDB", package: "GRDB.swift")],
            swiftSettings: strict
        ),
        .target(name: "HachimanSync", dependencies: ["HachimanDomain"], swiftSettings: strict),
        .target(name: "HachimanPosture", dependencies: ["HachimanDomain"], swiftSettings: strict),
        .target(name: "HachimanMobileThreat", dependencies: ["HachimanDomain", "HachimanThreatIntel", "HachimanPosture", "HachimanSync", "HachimanLowLevel"], swiftSettings: strict),
        .target(name: "HachimanNetwork", dependencies: ["HachimanDomain"], swiftSettings: strict),
        .target(name: "HachimanIPC", dependencies: ["HachimanDomain"], swiftSettings: strict),
        .target(
            name: "HachimanSensor",
            dependencies: ["HachimanDomain", "HachimanIPC"],
            swiftSettings: strict,
            linkerSettings: [.linkedLibrary("EndpointSecurity", .when(platforms: [.macOS])), .linkedLibrary("bsm", .when(platforms: [.macOS]))]
        ),
        // Test/diagnostic-only deterministic replay adapter (REQ-EPT-002). Never linked by
        // the system extension or daemon release targets.
        .target(name: "HachimanSensorReplay", dependencies: ["HachimanDomain", "HachimanSensor"], swiftSettings: strict),
        .target(
            name: "HachimanDaemonCore",
            dependencies: [
                "HachimanDomain", "HachimanRules", "HachimanPolicy", "HachimanThreatIntel", "HachimanNormalizer",
                "HachimanCorrelation", "HachimanStore", "HachimanSync", "HachimanIPC", "HachimanCrypto", "HachimanActions", "HachimanResponse",
            ],
            swiftSettings: strict
        ),
        .executableTarget(
            name: "HachimanDaemon", dependencies: ["HachimanDaemonCore", "HachimanSensor", "HachimanResponse"], swiftSettings: strict,
            linkerSettings: embeddedInfoPlist("daemon")
        ),
        .executableTarget(
            name: "HachimanResponder", dependencies: ["HachimanResponse", "HachimanActions", "HachimanIPC", "HachimanSync"], swiftSettings: strict,
            linkerSettings: embeddedInfoPlist("responder")
        ),
        .executableTarget(
            name: "HachimanCLI", dependencies: ["HachimanIPC", "HachimanDomain", "HachimanResponse"], swiftSettings: strict,
            linkerSettings: embeddedInfoPlist("cli")
        ),
        .testTarget(name: "HachimanDomainTests", dependencies: ["HachimanDomain"], swiftSettings: strict),
        .testTarget(name: "HachimanRulesTests", dependencies: ["HachimanRules", "HachimanDomain"], swiftSettings: strict),
        .testTarget(name: "HachimanResponseTests", dependencies: ["HachimanResponse", "HachimanActions", "HachimanSync", "HachimanDomain"], swiftSettings: strict),
        .testTarget(name: "HachimanActionsTests", dependencies: ["HachimanActions", "HachimanDomain"], swiftSettings: strict),
        .testTarget(name: "HachimanCryptoTests", dependencies: ["HachimanCrypto", "HachimanPolicy", "HachimanDomain"], swiftSettings: strict),
        .testTarget(name: "HachimanThreatIntelTests", dependencies: ["HachimanThreatIntel", "HachimanCrypto", "HachimanDomain"], swiftSettings: strict),
        .testTarget(name: "HachimanNormalizerTests", dependencies: ["HachimanNormalizer", "HachimanDomain"], swiftSettings: strict),
        .testTarget(name: "HachimanCorrelationTests", dependencies: ["HachimanCorrelation", "HachimanDomain"], swiftSettings: strict),
        .testTarget(
            name: "HachimanStoreTests",
            dependencies: ["HachimanStore", "HachimanDomain", "HachimanCrypto", .product(name: "GRDB", package: "GRDB.swift")],
            swiftSettings: strict
        ),
        .testTarget(name: "HachimanSyncTests", dependencies: ["HachimanSync", "HachimanDomain"], swiftSettings: strict),
        .testTarget(name: "HachimanMobileThreatTests", dependencies: ["HachimanMobileThreat", "HachimanThreatIntel", "HachimanDomain"], swiftSettings: strict),
        .testTarget(name: "HachimanPostureTests", dependencies: ["HachimanPosture", "HachimanDomain"], swiftSettings: strict),
        .testTarget(name: "HachimanIPCTests", dependencies: ["HachimanIPC", "HachimanDomain"], swiftSettings: strict),
        .testTarget(name: "HachimanSensorTests", dependencies: ["HachimanSensor", "HachimanSensorReplay", "HachimanDomain"], swiftSettings: strict),
        .testTarget(
            name: "HachimanDaemonCoreTests",
            dependencies: ["HachimanDaemonCore", "HachimanDomain", "HachimanIPC", "HachimanStore", "HachimanRules", "HachimanNormalizer", "HachimanCorrelation", "HachimanSensorReplay", "HachimanSensor", "HachimanSync", "HachimanActions", "HachimanResponse"],
            swiftSettings: strict
        ),
    ]
)
