import Foundation

/// Canonical UTC timestamps: `YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z` (REQ-EPT-025).
/// Parsing mirrors the Python reference exactly (integer microseconds,
/// fraction truncated, ASCII digits only, no leap seconds, Z only).
public enum UTCTimestamp {
    public static func parseMicros(_ text: String) -> Int64? {
        let b = Array(text.utf8)
        guard b.count >= 20, b.count <= 30 else { return nil }
        func digits(_ start: Int, _ len: Int) -> Int? {
            guard start + len <= b.count else { return nil }
            var v = 0
            for k in start..<(start + len) {
                guard b[k] >= 0x30, b[k] <= 0x39 else { return nil }
                v = v * 10 + Int(b[k] - 0x30)
            }
            return v
        }
        guard b[4] == UInt8(ascii: "-"), b[7] == UInt8(ascii: "-"), b[10] == UInt8(ascii: "T"),
            b[13] == UInt8(ascii: ":"), b[16] == UInt8(ascii: ":"),
            let y = digits(0, 4), let mo = digits(5, 2), let d = digits(8, 2),
            let h = digits(11, 2), let mi = digits(14, 2), let s = digits(17, 2)
        else { return nil }
        var micros = 0
        var idx = 19
        if b[idx] == UInt8(ascii: ".") {
            idx += 1
            let fracStart = idx
            while idx < b.count, b[idx] >= 0x30, b[idx] <= 0x39 { idx += 1 }
            let n = idx - fracStart
            guard n >= 1, n <= 9 else { return nil }
            var frac = Array(b[fracStart..<idx].prefix(6))
            while frac.count < 6 { frac.append(0x30) }
            micros = frac.reduce(0) { $0 * 10 + Int($1 - 0x30) }
        }
        guard idx == b.count - 1, b[idx] == UInt8(ascii: "Z") else { return nil }
        guard (1...9999).contains(y), (1...12).contains(mo), (0...23).contains(h), (0...59).contains(mi), (0...59).contains(s)
        else { return nil }
        guard (1...daysInMonth(y, mo)).contains(d) else { return nil }
        let days = Int64(daysFromCivil(y, mo, d))
        return (days * 86_400 + Int64(h * 3600 + mi * 60 + s)) * 1_000_000 + Int64(micros)
    }

    public static func format(micros: Int64) -> String {
        let (secs, us) = floorDivMod(micros, 1_000_000)
        let (days, sod) = floorDivMod(secs, 86_400)
        let (y, m, d) = civilFromDays(days)
        return String(
            format: "%04d-%02d-%02dT%02d:%02d:%02d.%06dZ", y, m, d, Int(sod / 3600), Int((sod % 3600) / 60), Int(sod % 60), Int(us))
    }

    public static func format(_ date: Date) -> String {
        format(micros: Int64((date.timeIntervalSince1970 * 1_000_000).rounded(.down)))
    }

    public static func micros(_ date: Date) -> Int64 { Int64((date.timeIntervalSince1970 * 1_000_000).rounded(.down)) }

    static func isLeap(_ y: Int) -> Bool { y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) }

    static func daysInMonth(_ y: Int, _ m: Int) -> Int {
        [31, isLeap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1]
    }

    static func floorDivMod(_ a: Int64, _ b: Int64) -> (Int64, Int64) {
        var q = a / b
        var r = a % b
        if r < 0 { q -= 1; r += b }
        return (q, r)
    }

    /// Howard Hinnant's days_from_civil; identical to the Python reference.
    static func daysFromCivil(_ y0: Int, _ m: Int, _ d: Int) -> Int {
        let y = m <= 2 ? y0 - 1 : y0
        let era = (y >= 0 ? y : y - 399) / 400
        let yoe = y - era * 400
        let doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return era * 146_097 + doe - 719_468
    }

    static func civilFromDays(_ z0: Int64) -> (Int, Int, Int) {
        let z = Int(z0) + 719_468
        let era = (z >= 0 ? z : z - 146_096) / 146_097
        let doe = z - era * 146_097
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365
        let y = yoe + era * 400
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        let mp = (5 * doy + 2) / 153
        let d = doy - (153 * mp + 2) / 5 + 1
        let m = mp + (mp < 10 ? 3 : -9)
        return (m <= 2 ? y + 1 : y, m, d)
    }
}
