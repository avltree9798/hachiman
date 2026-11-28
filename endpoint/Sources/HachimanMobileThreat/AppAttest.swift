import CryptoKit
import Foundation
import HachimanDomain

/// How the companion binds Apple App Attest to the console (matches
/// cloud/src/services/attest.py):
///  - attestation clientDataHash = SHA-256(challenge)
///  - assertion clientData = SHA-256(challenge) || SHA-256(exact report body bytes)
/// so a report is genuine only if the attested app key signed those exact bytes
/// in response to the console's latest one-time challenge.
public enum AppAttestBinding {
    public struct Error: Swift.Error, Equatable {
        public let reason: String
        public init(reason: String) { self.reason = reason }
    }

    public static func attestationClientDataHash(challenge: Data) -> Data { Data(SHA256.hash(data: challenge)) }

    public static func clientData(challenge: Data, body: Data) -> Data {
        Data(SHA256.hash(data: challenge)) + Data(SHA256.hash(data: body))
    }

    public static func assertionClientDataHash(challenge: Data, body: Data) -> Data {
        Data(SHA256.hash(data: clientData(challenge: challenge, body: body)))
    }

    public static func parseChallenge(_ body: Data) throws -> Data {
        guard let o = (try? StrictJSON.parse(body, maxBytes: 4096))?.objectValue, Set(o.keys) == ["challenge", "expires_at"],
            let c = o["challenge"]?.stringValue.flatMap({ Data(base64Encoded: $0) }), c.count == 32
        else { throw Error(reason: "malformed challenge") }
        return c
    }
}
