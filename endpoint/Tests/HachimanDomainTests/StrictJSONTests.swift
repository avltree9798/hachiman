import Foundation
import Testing
@testable import HachimanDomain

@Suite("StrictJSON")
struct StrictJSONTests {
    @Test func parsesScalarsPreservingIntBoolDoubleDistinction() throws {
        let v = try StrictJSON.parse(#"{"i":1,"b":true,"d":1.0,"e":1e2,"s":"x","n":null,"neg":-9223372036854775808}"#)
        #expect(v["i"] == .int(1))
        #expect(v["b"] == .bool(true))
        #expect(v["d"] == .double(1.0))
        #expect(v["e"] == .double(100))
        #expect(v["s"] == .string("x"))
        #expect(v["n"] == .null)
        #expect(v["neg"] == .int(Int64.min))
    }

    @Test func integersOutsideInt64BecomeNonIntegers() throws {
        let v = try StrictJSON.parse(#"{"big":9223372036854775808}"#)
        #expect(v["big"]?.intValue == nil)
    }

    @Test func decodesEscapesAndSurrogatePairs() throws {
        let v = try StrictJSON.parse(#"["a\"b\\c\/d\n\t\u00e9\ud83d\ude00"]"#)
        #expect(v.arrayValue?.first == .string("a\"b\\c/d\n\té😀"))
    }

    @Test(arguments: [
        "", "{", "[1,]", "{\"a\":1,}", "{\"a\":1,\"a\":2}", "01", "1.", ".5", "+1", "-", "1e", "NaN", "Infinity",
        "\"\\ud800\"", "\"\\x\"", "\"a\u{0001}\"", "[1] [2]", "tru", "nul", "{\"a\" 1}", "{1:2}", "\"\\u12\"",
    ])
    func rejectsMalformedInput(_ text: String) {
        #expect(throws: StrictJSON.Error.self) { try StrictJSON.parse(text) }
    }

    @Test func rejectsExcessiveDepth() {
        let deep = String(repeating: "[", count: 65) + String(repeating: "]", count: 65)
        #expect(throws: StrictJSON.Error.self) { try StrictJSON.parse(deep) }
        let ok = String(repeating: "[", count: 64) + String(repeating: "]", count: 64)
        #expect((try? StrictJSON.parse(ok)) != nil)
    }

    @Test func rejectsOversizedDocument() {
        let big = "\"" + String(repeating: "a", count: 2_000_000) + "\""
        #expect(throws: StrictJSON.Error.self) { try StrictJSON.parse(Data(big.utf8), maxBytes: 1_000_000) }
    }

    @Test func rejectsInvalidUTF8() {
        #expect(throws: StrictJSON.Error.self) { try StrictJSON.parse(Data([0x22, 0xff, 0x22])) }
    }

    @Test func canonicalSerializationIsSortedAndCompact() throws {
        let v: JSONValue = .object(["b": .int(1), "a": .array([.bool(false), .null, .string("é\n\"")])])
        #expect(String(decoding: v.canonicalData(), as: UTF8.self) == #"{"a":[false,null,"é\n\""],"b":1}"#)
    }

    @Test func roundTripsThroughCanonicalForm() throws {
        let text = #"{"z":{"y":[1,2,{"x":"\u0007"}]},"a":-5}"#
        let v = try StrictJSON.parse(text)
        let again = try StrictJSON.parse(v.canonicalData())
        #expect(v == again)
    }
}
