import CryptoKit
import Foundation
import HachimanDomain

/// Digest primitives (CryptoKit). No custom cryptography.
public enum Digests {
    public static func sha256(_ data: Data) -> [UInt8] { Array(SHA256.hash(data: data)) }
    public static func sha256Hex(_ data: Data) -> String { Hex.encode(sha256(data)) }

    /// Incremental hashing for bounded chunked reads (REQ-EPT-013a).
    public struct Incremental: ~Copyable {
        var hasher = SHA256()
        public init() {}
        public mutating func update(_ bytes: UnsafeRawBufferPointer) { hasher.update(bufferPointer: bytes) }
        public consuming func finalize() -> [UInt8] { Array(hasher.finalize()) }
    }

    /// Constant-time byte comparison for secrets (REQ-CLD-012).
    public static func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }
}

public enum Signatures {
    /// Verifies an Ed25519 signature; any malformed input is a verification failure.
    public static func verifyEd25519(publicKey: Data, signature: Data, message: Data) -> Bool {
        guard publicKey.count == 32, signature.count == 64,
            let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
        else { return false }
        return key.isValidSignature(signature, for: message)
    }
}

/// Cryptographically secure random bytes (SecRandom via SystemRandomNumberGenerator).
public enum SecureRandom {
    public static func bytes(_ count: Int) -> [UInt8] {
        var g = SystemRandomNumberGenerator()
        return (0..<count).map { _ in UInt8.random(in: .min ... .max, using: &g) }
    }
}
