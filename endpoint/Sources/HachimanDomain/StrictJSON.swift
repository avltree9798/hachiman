import Foundation

/// Bounded, strict RFC 8259 JSON parser for untrusted input (IPC, policy
/// bundles, cloud responses, fixtures). It rejects duplicate keys, lone
/// surrogates, raw control characters, trailing content and excessive depth or
/// size. It never executes or interprets input beyond building values.
public enum StrictJSON {
    public struct Error: Swift.Error, Sendable, CustomStringConvertible, Equatable {
        public let message: String
        public let offset: Int
        public var description: String { "JSON error at \(offset): \(message)" }
    }

    public static let defaultMaxBytes = 4 * 1024 * 1024
    public static let maxDepth = 64

    public static func parse(_ text: String, maxBytes: Int = defaultMaxBytes) throws -> JSONValue {
        try parse(Data(text.utf8), maxBytes: maxBytes)
    }

    public static func parse(_ data: Data, maxBytes: Int = defaultMaxBytes) throws -> JSONValue {
        guard data.count <= maxBytes else { throw Error(message: "document too large", offset: 0) }
        // Validate UTF-8 up front so string slicing below is safe.
        guard String(validating: data, as: UTF8.self) != nil else {
            throw Error(message: "invalid UTF-8", offset: 0)
        }
        var p = Parser(bytes: [UInt8](data))
        p.skipWS()
        let v = try p.value(depth: 0)
        p.skipWS()
        guard p.i == p.bytes.count else { throw p.err("trailing content") }
        return v
    }

    struct Parser {
        let bytes: [UInt8]
        var i = 0

        func err(_ m: String) -> Error { Error(message: m, offset: i) }

        mutating func skipWS() {
            while i < bytes.count, [0x20, 0x09, 0x0A, 0x0D].contains(bytes[i]) { i += 1 }
        }

        mutating func expect(_ literal: String) throws {
            let lit = Array(literal.utf8)
            guard i + lit.count <= bytes.count, Array(bytes[i..<(i + lit.count)]) == lit else { throw err("invalid literal") }
            i += lit.count
        }

        mutating func value(depth: Int) throws -> JSONValue {
            guard depth <= StrictJSON.maxDepth else { throw err("nesting too deep") }
            guard i < bytes.count else { throw err("unexpected end") }
            switch bytes[i] {
            case UInt8(ascii: "{"): return try object(depth: depth + 1)
            case UInt8(ascii: "["): return try array(depth: depth + 1)
            case UInt8(ascii: "\""): return .string(try string())
            case UInt8(ascii: "t"): try expect("true"); return .bool(true)
            case UInt8(ascii: "f"): try expect("false"); return .bool(false)
            case UInt8(ascii: "n"): try expect("null"); return .null
            default: return try number()
            }
        }

        mutating func object(depth: Int) throws -> JSONValue {
            guard depth <= StrictJSON.maxDepth else { throw err("nesting too deep") }
            i += 1
            var out: [String: JSONValue] = [:]
            skipWS()
            if i < bytes.count, bytes[i] == UInt8(ascii: "}") { i += 1; return .object(out) }
            while true {
                skipWS()
                guard i < bytes.count, bytes[i] == UInt8(ascii: "\"") else { throw err("expected key") }
                let key = try string()
                guard out[key] == nil else { throw err("duplicate key") }
                skipWS()
                guard i < bytes.count, bytes[i] == UInt8(ascii: ":") else { throw err("expected colon") }
                i += 1
                skipWS()
                out[key] = try value(depth: depth)
                skipWS()
                guard i < bytes.count else { throw err("unexpected end") }
                if bytes[i] == UInt8(ascii: ",") { i += 1; continue }
                if bytes[i] == UInt8(ascii: "}") { i += 1; return .object(out) }
                throw err("expected , or }")
            }
        }

        mutating func array(depth: Int) throws -> JSONValue {
            guard depth <= StrictJSON.maxDepth else { throw err("nesting too deep") }
            i += 1
            var out: [JSONValue] = []
            skipWS()
            if i < bytes.count, bytes[i] == UInt8(ascii: "]") { i += 1; return .array(out) }
            while true {
                skipWS()
                out.append(try value(depth: depth))
                skipWS()
                guard i < bytes.count else { throw err("unexpected end") }
                if bytes[i] == UInt8(ascii: ",") { i += 1; continue }
                if bytes[i] == UInt8(ascii: "]") { i += 1; return .array(out) }
                throw err("expected , or ]")
            }
        }

        mutating func hex4() throws -> UInt32 {
            guard i + 4 <= bytes.count else { throw err("short unicode escape") }
            var v: UInt32 = 0
            for _ in 0..<4 {
                let c = bytes[i]
                let d: UInt32
                switch c {
                case 0x30...0x39: d = UInt32(c - 0x30)
                case 0x41...0x46: d = UInt32(c - 0x41 + 10)
                case 0x61...0x66: d = UInt32(c - 0x61 + 10)
                default: throw err("bad hex digit")
                }
                v = v * 16 + d
                i += 1
            }
            return v
        }

        mutating func string() throws -> String {
            i += 1  // opening quote
            var scalars = String.UnicodeScalarView()
            var runStart = i
            func flush(_ end: Int) {
                if end > runStart {
                    // Bytes were validated as UTF-8 and runs never split a scalar
                    // (we only stop at ASCII '"' or '\').
                    scalars.append(contentsOf: String(decoding: bytes[runStart..<end], as: UTF8.self).unicodeScalars)
                }
            }
            while true {
                guard i < bytes.count else { throw err("unterminated string") }
                let c = bytes[i]
                if c == UInt8(ascii: "\"") {
                    flush(i)
                    i += 1
                    return String(scalars)
                }
                if c < 0x20 { throw err("control character in string") }
                if c == UInt8(ascii: "\\") {
                    flush(i)
                    i += 1
                    guard i < bytes.count else { throw err("bad escape") }
                    let e = bytes[i]
                    i += 1
                    switch e {
                    case UInt8(ascii: "\""): scalars.append("\"")
                    case UInt8(ascii: "\\"): scalars.append("\\")
                    case UInt8(ascii: "/"): scalars.append("/")
                    case UInt8(ascii: "b"): scalars.append("\u{08}")
                    case UInt8(ascii: "f"): scalars.append("\u{0C}")
                    case UInt8(ascii: "n"): scalars.append("\n")
                    case UInt8(ascii: "r"): scalars.append("\r")
                    case UInt8(ascii: "t"): scalars.append("\t")
                    case UInt8(ascii: "u"):
                        let hi = try hex4()
                        if (0xD800...0xDBFF).contains(hi) {
                            guard i + 1 < bytes.count, bytes[i] == UInt8(ascii: "\\"), bytes[i + 1] == UInt8(ascii: "u") else {
                                throw err("lone high surrogate")
                            }
                            i += 2
                            let lo = try hex4()
                            guard (0xDC00...0xDFFF).contains(lo) else { throw err("invalid low surrogate") }
                            let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            scalars.append(Unicode.Scalar(cp)!)
                        } else if (0xDC00...0xDFFF).contains(hi) {
                            throw err("lone low surrogate")
                        } else {
                            scalars.append(Unicode.Scalar(hi)!)
                        }
                    default: throw err("bad escape")
                    }
                    runStart = i
                    continue
                }
                i += 1
            }
        }

        mutating func number() throws -> JSONValue {
            let start = i
            var isInteger = true
            if i < bytes.count, bytes[i] == UInt8(ascii: "-") { i += 1 }
            guard i < bytes.count, (0x30...0x39).contains(bytes[i]) else { throw err("invalid number") }
            if bytes[i] == 0x30 {
                i += 1
                if i < bytes.count, (0x30...0x39).contains(bytes[i]) { throw err("leading zero") }
            } else {
                while i < bytes.count, (0x30...0x39).contains(bytes[i]) { i += 1 }
            }
            if i < bytes.count, bytes[i] == UInt8(ascii: ".") {
                isInteger = false
                i += 1
                guard i < bytes.count, (0x30...0x39).contains(bytes[i]) else { throw err("invalid fraction") }
                while i < bytes.count, (0x30...0x39).contains(bytes[i]) { i += 1 }
            }
            if i < bytes.count, bytes[i] == UInt8(ascii: "e") || bytes[i] == UInt8(ascii: "E") {
                isInteger = false
                i += 1
                if i < bytes.count, bytes[i] == UInt8(ascii: "+") || bytes[i] == UInt8(ascii: "-") { i += 1 }
                guard i < bytes.count, (0x30...0x39).contains(bytes[i]) else { throw err("invalid exponent") }
                while i < bytes.count, (0x30...0x39).contains(bytes[i]) { i += 1 }
            }
            let text = String(decoding: bytes[start..<i], as: UTF8.self)
            if isInteger, let v = Int64(text) { return .int(v) }
            guard let d = Double(text), d.isFinite else { throw err("number out of range") }
            return .double(d)
        }
    }
}
