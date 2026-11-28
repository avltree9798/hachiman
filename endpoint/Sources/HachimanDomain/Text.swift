import Foundation

/// Deterministic text primitives shared with the Python reference.
public enum Text {
    public static func nfc(_ s: String) -> String { s.precomposedStringWithCanonicalMapping }

    /// Folds ASCII A–Z only (operator-semantics.md).
    public static func asciiFold(_ s: String) -> String {
        var v = String.UnicodeScalarView()
        for u in s.unicodeScalars {
            v.append((0x41...0x5A).contains(u.value) ? Unicode.Scalar(u.value + 32)! : u)
        }
        return String(v)
    }

    /// Unicode scalar values; used for exact (non canonical-equivalence) comparison.
    public static func scalars(_ s: String) -> [UInt32] { s.unicodeScalars.map(\.value) }

    /// Basename by deterministic extraction (REQ-EPT-025 process.executable_basename).
    public static func basename(_ path: String?) -> String? {
        guard let path, !path.isEmpty else { return nil }
        var trimmed = Substring(path)
        while trimmed.count > 1, trimmed.hasSuffix("/") { trimmed = trimmed.dropLast() }
        guard let last = trimmed.split(separator: "/", omittingEmptySubsequences: true).last else { return nil }
        return String(last)
    }
}
