import DeviceCheck
import Foundation
import HachimanDomain
import HachimanMobileThreat
import HachimanSync
import Security

/// Apple App Attest for the companion. The Secure Enclave key proves to the
/// console that reports come from the genuine, unmodified app; a jailbreak tweak
/// can hide files from us but cannot sign as this key.
struct AppAttestor {
    static let keychainService = "uk.co.avltree9798.hachiman.companion.attest"

    enum Outcome { case signed(String), unsupported, failed }

    let api: APIClient
    let credential: Credential

    private var service: DCAppAttestService { .shared }

    /// Signs `body` for the heartbeat; attests a key first if we don't have one.
    func assertion(for body: Data) async -> Outcome {
        guard service.isSupported else { return .unsupported }
        do {
            let keyID = try await attestedKeyID()
            let challenge = try await fetchChallenge()
            let hash = AppAttestBinding.assertionClientDataHash(challenge: challenge, body: body)
            let assertion = try await service.generateAssertion(keyID, clientDataHash: hash)
            return .signed(assertion.base64EncodedString())
        } catch let e as DCError where e.code == .invalidKey || e.code == .invalidInput {
            Self.forgetKey()  // e.g. restored from backup to a new device: attest a fresh key next time
            return .failed
        } catch {
            return .failed
        }
    }

    private func attestedKeyID() async throws -> String {
        if let k = Self.loadKey() { return k }
        let keyID = try await service.generateKey()
        let challenge = try await fetchChallenge()
        let attestation = try await service.attestKey(keyID, clientDataHash: AppAttestBinding.attestationClientDataHash(challenge: challenge))
        let body: JSONValue = ["key_id": .string(keyID), "attestation": .string(attestation.base64EncodedString())]
        let resp = try await api.post("/api/v1/device/attest", body: body, credential: credential)
        guard resp.status == 200 else { throw AppAttestBinding.Error(reason: "attestation rejected (HTTP \(resp.status))") }
        Self.saveKey(keyID)  // only once the console has accepted it
        return keyID
    }

    private func fetchChallenge() async throws -> Data {
        let resp = try await api.get("/api/v1/device/attest/challenge", credential: credential)
        guard resp.status == 200 else { throw AppAttestBinding.Error(reason: "challenge HTTP \(resp.status)") }
        return try AppAttestBinding.parseChallenge(resp.body)
    }

    // MARK: Keychain (this device only, never synced or backed up to another device)

    static func loadKey() -> String? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: keychainService,
                                kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }

    static func saveKey(_ keyID: String) {
        forgetKey()
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: keychainService,
                                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                                kSecValueData as String: Data(keyID.utf8)]
        SecItemAdd(q as CFDictionary, nil)
    }

    static func forgetKey() {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: keychainService] as CFDictionary)
    }
}
