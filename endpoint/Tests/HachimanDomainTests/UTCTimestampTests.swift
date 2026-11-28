import Testing
@testable import HachimanDomain

@Suite("UTC timestamps")
struct UTCTimestampTests {
    @Test(arguments: [
        ("1970-01-01T00:00:00Z", Int64(0)),
        ("1970-01-01T00:00:00.5Z", 500_000),
        ("2000-02-29T00:00:00Z", 951_782_400_000_000),
        ("2026-11-27T10:00:00.123456789Z", 1_795_773_600_123_456),
        ("1969-12-31T23:59:59Z", -1_000_000),
    ])
    func parses(_ text: String, _ micros: Int64) {
        #expect(UTCTimestamp.parseMicros(text) == micros)
    }

    @Test(arguments: [
        "2026-11-27T10:00:00", "2026-11-27T10:00:00+00:00", "2026-11-27 10:00:00Z", "2026-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z", "2026-11-27T24:00:00Z", "2026-11-27T10:00:60Z", "2026-11-27T10:00:00.Z",
        "2026-11-27T10:00:00.1234567890Z", "２０２６-11-27T10:00:00Z", "0000-01-01T00:00:00Z",
    ])
    func rejects(_ text: String) {
        #expect(UTCTimestamp.parseMicros(text) == nil)
    }

    @Test func formatsRoundTrip() {
        let micros: Int64 = 1_795_773_600_123_456
        #expect(UTCTimestamp.format(micros: micros) == "2026-11-27T10:00:00.123456Z")
        #expect(UTCTimestamp.parseMicros(UTCTimestamp.format(micros: micros)) == micros)
        #expect(UTCTimestamp.format(micros: -1_000_000) == "1969-12-31T23:59:59.000000Z")
    }
}
