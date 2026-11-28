import Foundation
import HachimanDomain
import HachimanThreatIntel

/// Indicator data shared by the app and its extensions through the App Group
/// container. Extensions only read it; the app writes it after verification.
/// It falls back to the pack bundled inside the signed app.
enum SharedIndicators {
    static let appGroup = "group.uk.co.avltree9798.hachiman"
    static let setID = "malicious-domains"

    static var container: URL? { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) }
    static var packURL: URL? { container?.appending(path: "iocs.json") }
    static var blockerURL: URL? { container?.appending(path: "safari-rules.json") }
    /// Ad-blocking rules downloaded from the console (verified and WebKit-compiled by the app first).
    static var adBlockURL: URL? { container?.appending(path: "adblock-rules.json") }

    static func loadPack() -> IOCPack? {
        let now = UTCTimestamp.micros(Date())
        if let url = packURL, let data = try? Data(contentsOf: url), let pack = try? IOCPack.load(data, nowMicros: now) { return pack }
        guard let bundled = Bundle.main.url(forResource: "bundled-iocs", withExtension: "json"),
            let data = try? Data(contentsOf: bundled)
        else { return nil }
        return try? IOCPack.load(data, nowMicros: now)
    }
}
