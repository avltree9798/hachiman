import Foundation
import HachimanActions
import HachimanDomain
import HachimanMobileThreat
import HachimanSync
import HachimanThreatIntel
import Security
import WebKit

/// Downloads the lists the console publishes: the ad-blocking rules and the
/// malicious-host list. Everything is signed with the console's action key, pinned
/// on first use over the authenticated channel. A list is installed only after its
/// signature, every chunk's digest, the safety check and a WebKit compile all pass;
/// otherwise the last good list stays in use.
@MainActor
final class ContentSync {
    static let threatInterval: TimeInterval = 6 * 3600
    private let d = UserDefaults.standard
    private let adVersionKey = "lists.adblock.version"
    private let threatStampKey = "lists.threat.updated_at"
    private let threatFetchedKey = "lists.threat.fetched_at"
    private static let maxPages = 40

    var adStatus: String?
    var threatStatus: String?

    func run(api: APIClient, credential: Credential, deviceID: String, protection: ProtectionModel) async {
        guard let pin = await ensurePin(api: api, credential: credential, deviceID: deviceID) else {
            adStatus = "Couldn't get the console's signing key."
            return
        }
        let verifier = ListVerifier(pin: pin, deviceID: deviceID)
        guard let resp = try? await api.get("/api/v1/device/lists", credential: credential), resp.status == 200,
            let index = try? StrictJSON.parse(resp.body, maxBytes: 64 * 1024)
        else { return }
        if let entry = index["adblock"], !entry.isNull, let manifest = entry["manifest"] {
            await syncAdList(api: api, credential: credential, verifier: verifier, envelope: manifest.canonicalData(), protection: protection)
        } else if d.object(forKey: adVersionKey) == nil {
            adStatus = "No ad list published in the console yet."
        }
        if let threat = index["threat"], let stamp = threat["updated_at"]?.stringValue {
            let due = Date().timeIntervalSince1970 - d.double(forKey: threatFetchedKey) >= Self.threatInterval
            if stamp != d.string(forKey: threatStampKey) && due || SharedIndicators.packURL.map({ !FileManager.default.fileExists(atPath: $0.path) }) ?? false {
                await syncThreatHosts(api: api, credential: credential, verifier: verifier, stamp: stamp, protection: protection)
            }
        } else {
            threatStatus = "The console isn't collecting malicious domains yet."
        }
    }

    // MARK: ad list

    private func syncAdList(api: APIClient, credential: Credential, verifier: ListVerifier, envelope: Data, protection: ProtectionModel) async {
        let installed = d.object(forKey: adVersionKey) as? Int64 ?? (d.object(forKey: adVersionKey) as? Int).map(Int64.init)
        let manifest: VerifiedListManifest
        do {
            manifest = try verifier.verifyManifest(envelope, name: "adblock", installedVersion: installed)
        } catch CommandRejection.replayed {
            return  // already running this version (or newer)
        } catch {
            adStatus = "The console's ad list failed verification; keeping the current list."
            return
        }
        var parts: [Data] = []
        for i in manifest.chunks.indices {
            guard let r = try? await api.get("/api/v1/device/lists/\(manifest.id)/chunks/\(i)", credential: credential), r.status == 200,
                let b64 = (try? StrictJSON.parse(r.body, maxBytes: 1 << 20))?["data"]?.stringValue, let part = Data(base64Encoded: b64)
            else { adStatus = "Ad list download interrupted; will retry."; return }
            parts.append(part)
        }
        let list: Data
        let rules: Int
        do {
            list = try ListVerifier.assemble(parts, manifest: manifest)
            rules = try AdListSafety.check(list)
        } catch let p as AdListSafety.Problem {
            adStatus = "Ad list version \(manifest.version) refused: \(p). Keeping the current list."
            return
        } catch {
            adStatus = "Ad list version \(manifest.version) didn't match its signature; keeping the current list."
            return
        }
        // Safari compiles a list all-or-nothing: prove it compiles before handing it over.
        guard await Self.compiles(list) else {
            adStatus = "Ad list version \(manifest.version) doesn't compile in Safari; keeping the current list."
            return
        }
        guard let url = SharedIndicators.adBlockURL,
            (try? list.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])) != nil
        else { return }
        d.set(manifest.version, forKey: adVersionKey)
        adStatus = "Ad list version \(manifest.version): \(rules.formatted()) rules."
        await protection.reloadAdBlocking()
    }

    static func compiles(_ list: Data) async -> Bool {
        await withCheckedContinuation { c in
            WKContentRuleListStore.default().compileContentRuleList(forIdentifier: "hachiman-adblock-check",
                                                                    encodedContentRuleList: String(decoding: list, as: UTF8.self)) { l, _ in
                c.resume(returning: l != nil)
            }
        }
    }

    // MARK: malicious hosts

    private func syncThreatHosts(api: APIClient, credential: Credential, verifier: ListVerifier, stamp: String, protection: ProtectionModel) async {
        var hosts: [String] = []
        var after = ""
        let now = UTCTimestamp.micros(Date())
        for _ in 0..<Self.maxPages {
            let path = "/api/v1/device/threat-hosts" + (after.isEmpty ? "" : "?after=\(after)")
            guard let r = try? await api.get(path, credential: credential), r.status == 200,
                let page = try? verifier.verifyThreatPage(r.body, after: after, nowMicros: now)
            else { threatStatus = "Malicious-domain update failed; keeping the current list."; return }
            hosts += page.hosts.filter(URLCanonicaliser.isCanonicalHostname)
            guard let next = page.next else {
                install(hosts: hosts, stamp: stamp, protection: protection)
                await protection.reloadThreatData()
                return
            }
            after = next
        }
        threatStatus = "Malicious-domain list is larger than this app accepts; keeping the current list."
    }

    private func install(hosts: [String], stamp: String, protection: ProtectionModel) {
        let expires = Date().addingTimeInterval(14 * 86400)
        let pack: JSONValue = ["format": "hachiman.iocpack.v1", "sets": ["malicious-domains": [
            "type": "domain", "entries": .array(Array(Set(hosts)).sorted().map(JSONValue.string)), "revoked": [], "confidence": "medium",
            "licence": "CC0-1.0", "provenance": "your Hachiman console (abuse.ch URLhaus)",
            "expires_at": .string(UTCTimestamp.format(micros: UTCTimestamp.micros(expires))),
        ]]]
        let data = pack.canonicalData()
        guard (try? IOCPack.load(data, nowMicros: UTCTimestamp.micros(Date()))) != nil, let url = SharedIndicators.packURL,
            (try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])) != nil
        else { threatStatus = "Couldn't store the malicious-domain list."; return }
        d.set(stamp, forKey: threatStampKey)
        d.set(Date().timeIntervalSince1970, forKey: threatFetchedKey)
        threatStatus = nil
    }

    // MARK: pinned signing key (Keychain, this device only)

    private static let pinService = "uk.co.avltree9798.hachiman.actionkey"

    private func ensurePin(api: APIClient, credential: Credential, deviceID: String) async -> PinnedActionKey? {
        if let p = Self.loadPin(deviceID) { return p }
        guard let r = try? await api.get("/api/v1/device/action-key", credential: credential), r.status == 200,
            let o = (try? StrictJSON.parse(r.body, maxBytes: 4096))?.objectValue, Set(o.keys) == ["key_id", "public_key", "deployment_id"],
            let kid = o["key_id"]?.stringValue, (1...64).contains(kid.utf8.count),
            let pk = o["public_key"]?.stringValue.flatMap({ Data(base64Encoded: $0) }), pk.count == 32,
            let dep = o["deployment_id"]?.stringValue, (1...128).contains(dep.utf8.count)
        else { return nil }
        let pin = PinnedActionKey(keyID: kid, publicKey: pk, deploymentID: dep)
        guard let data = try? JSONEncoder().encode(pin) else { return nil }
        let add: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Self.pinService,
                                  kSecAttrAccount as String: deviceID, kSecValueData as String: data,
                                  kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess ? pin : nil
    }

    private static func loadPin(_ deviceID: String) -> PinnedActionKey? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: pinService,
                                kSecAttrAccount as String: deviceID, kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        return try? JSONDecoder().decode(PinnedActionKey.self, from: data)
    }

    /// Disconnecting forgets the console's key and version history; downloaded lists keep protecting.
    func forget() {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Self.pinService] as CFDictionary)
        for k in [adVersionKey, threatStampKey, threatFetchedKey] { d.removeObject(forKey: k) }
        adStatus = nil
        threatStatus = nil
    }
}
