import Foundation
import HachimanDomain
#if canImport(Security)
import Security
#endif

public enum SyncError: Error, Sendable, Equatable {
    case insecureURL, invalidPath, credentialRejected, malformedResponse, invalidCredential, storage(String)
}

/// Opaque bearer credential. Never printed, logged or put in diagnostics (REQ-CLD-012).
public struct Credential: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let token: String
    public init(token: String) { self.token = token }
    public var description: String { "Credential(<redacted>)" }
    public var debugDescription: String { description }

    static func wellFormed(_ t: String) -> Bool {
        guard t.hasPrefix("hmd_") else { return false }
        let body = t.utf8.dropFirst(4)
        return body.count == 43 && body.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || $0 == 0x2D || $0 == 0x5F }
    }
}

// MARK: - Console URL

public enum ConsoleURL {
    /// Console base URL: https only, no credentials, no path, query or fragment.
    public static func parse(_ raw: String) throws -> URL {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasSuffix("/") { s.removeLast() }
        guard s.utf8.count <= 2048, let c = URLComponents(string: s), c.scheme == "https", let host = c.host, !host.isEmpty,
            c.user == nil, c.password == nil, c.path.isEmpty, c.query == nil, c.fragment == nil, let url = c.url
        else { throw SyncError.insecureURL }
        return url
    }
}

// MARK: - Retry and schedule

public struct RetryPolicy: Sendable {
    public let base: Int
    public let cap: Int
    public static let maxRetryAfter = 86_400
    public init(base: Int = 30, cap: Int = 3600) {
        self.base = base
        self.cap = cap
    }

    /// Full-jitter exponential backoff (max 1 h). A server Retry-After is a
    /// lower bound, itself bounded to 24 h.
    public func delay(attempt: Int, retryAfter: Int?, random: (ClosedRange<Int>) -> Int = { Int.random(in: $0) }) -> Int {
        let exp = min(cap, base << min(max(attempt - 1, 0), 20))
        let jittered = max(1, random(1...max(1, exp)))
        guard let ra = retryAfter, ra > 0 else { return jittered }
        return max(min(ra, Self.maxRetryAfter), jittered)
    }
}

public enum Schedule {
    /// 15 minutes plus up to 2 minutes of jitter (REQ-CLD-019).
    public static func heartbeatInterval() -> Int { 15 * 60 + Int.random(in: 0...120) }
    public static let alertBatchInterval = 60
    public static let policyFetchInterval = 3600
}

public enum SyncOutcome: Sendable, Equatable {
    case ok, retry, permanent, credentialRejected

    public static func classify(status: Int) -> SyncOutcome {
        switch status {
        case 200...299: .ok
        case 401, 403: .credentialRejected  // pause sync; never retried blindly
        case 429, 500...599: .retry
        default: .permanent
        }
    }
}

public enum ItemResult: Sendable, Equatable { case delivered, retry, permanent(String) }

public enum ItemResults {
    /// Maps a batch receipt to per-message results. Only messages we sent are
    /// considered, and a missing receipt is a retry, never "delivered".
    public static func parse(_ body: Data, sent: [String]) throws -> [String: ItemResult] {
        guard let items = (try? StrictJSON.parse(body, maxBytes: 256 * 1024))?["items"]?.arrayValue else { throw SyncError.malformedResponse }
        var out: [String: ItemResult] = Dictionary(uniqueKeysWithValues: sent.map { ($0, ItemResult.retry) })
        for it in items {
            guard let id = it["message_id"]?.stringValue, out[id] != nil, let status = it["status"]?.stringValue else { continue }
            switch status {
            case "accepted", "duplicate": out[id] = .delivered
            case "rejected":
                out[id] = it["retryable"] == .bool(true) ? .retry : .permanent(String((it["code"]?.stringValue ?? "rejected").prefix(64)))
            default: out[id] = .retry
            }
        }
        return out
    }
}

// MARK: - Transport

public struct HTTPRequest: Sendable {
    public let method: String
    public let url: URL
    public let headers: [String: String]
    public let body: Data?
    public init(method: String, url: URL, headers: [String: String], body: Data?) {
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body
    }
}

public struct HTTPResponse: Sendable {
    public let status: Int
    public let body: Data
    public let headers: [String: String]
    public init(status: Int, body: Data, headers: [String: String]) {
        self.status = status
        self.body = body
        self.headers = headers
    }
    public var retryAfter: Int? { headers.first { $0.key.lowercased() == "retry-after" }.flatMap { Int($0.value) } }
}

public protocol HTTPTransport: Sendable {
    func send(_ request: HTTPRequest) async throws -> HTTPResponse
}

public struct RedirectGuard: Sendable {
    let allowedHost: String
    public init(allowedHost: String) { self.allowedHost = allowedHost.lowercased() }
    public func allows(_ url: URL) -> Bool { url.scheme == "https" && url.host?.lowercased() == allowedHost }
}

/// URLSession transport: ephemeral (no cookies, cache or credential storage),
/// system TLS trust (no custom trust overrides), and no off-host redirects.
public final class URLSessionTransport: NSObject, HTTPTransport, URLSessionTaskDelegate, @unchecked Sendable {
    let session: URLSession
    let guardrail: RedirectGuard

    public init(allowedHost: String, timeout: TimeInterval = 30) {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.httpCookieAcceptPolicy = .never
        cfg.httpShouldSetCookies = false
        cfg.urlCache = nil
        cfg.urlCredentialStorage = nil
        cfg.timeoutIntervalForRequest = timeout
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv12
        guardrail = RedirectGuard(allowedHost: allowedHost)
        session = URLSession(configuration: cfg)
        super.init()
    }

    public func urlSession(_ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection r: HTTPURLResponse, newRequest: URLRequest) async -> URLRequest? {
        guard let u = newRequest.url, guardrail.allows(u) else { return nil }
        return newRequest
    }

    public func send(_ r: HTTPRequest) async throws -> HTTPResponse {
        var req = URLRequest(url: r.url)
        req.httpMethod = r.method
        req.httpBody = r.body
        for (k, v) in r.headers { req.setValue(v, forHTTPHeaderField: k) }
        let (data, resp) = try await session.data(for: req, delegate: self)
        guard let http = resp as? HTTPURLResponse, data.count <= 1 << 20 else { throw SyncError.malformedResponse }
        var headers: [String: String] = [:]
        for (k, v) in http.allHeaderFields { headers[String(describing: k)] = String(describing: v) }
        return HTTPResponse(status: http.statusCode, body: data, headers: headers)
    }
}

final class RefuseRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection r: HTTPURLResponse, newRequest: URLRequest) async -> URLRequest? { nil }
}

public struct APIClient: Sendable {
    let baseURL: URL
    let transport: any HTTPTransport

    public init(baseURL: URL, transport: any HTTPTransport) throws {
        guard baseURL.scheme == "https", baseURL.host != nil, baseURL.user == nil else { throw SyncError.insecureURL }
        self.baseURL = baseURL
        self.transport = transport
    }

    func url(for path: String) throws -> URL {
        guard path.hasPrefix("/api/v1/"), !path.contains(".."), !path.contains("//"), !path.contains("\\"), !path.contains("@") else {
            throw SyncError.invalidPath
        }
        guard let u = URL(string: path, relativeTo: baseURL)?.absoluteURL, u.host == baseURL.host, u.scheme == "https" else { throw SyncError.invalidPath }
        return u
    }

    /// Extra headers are allow-listed: callers can never override auth or content headers.
    static let allowedExtraHeaders: Set<String> = ["x-hachiman-assertion"]

    public func post(_ path: String, body: JSONValue, credential: Credential?, headers extra: [String: String] = [:]) async throws -> HTTPResponse {
        var h = ["Content-Type": "application/json", "Accept": "application/json"]
        if let credential { h["Authorization"] = "Bearer " + credential.token }
        for (k, v) in extra {
            guard Self.allowedExtraHeaders.contains(k.lowercased()), v.utf8.count <= 8192, !v.contains("\r"), !v.contains("\n") else {
                throw SyncError.invalidPath
            }
            h[k] = v
        }
        return try await transport.send(HTTPRequest(method: "POST", url: try url(for: path), headers: h, body: body.canonicalData()))
    }

    /// Large authenticated GET (agent releases): its own ephemeral session, no redirects
    /// (the credential never leaves the console host), body capped at `maxBytes`.
    public func download(_ path: String, credential: Credential, maxBytes: Int) async throws -> Data {
        var req = URLRequest(url: try url(for: path))
        req.setValue("Bearer " + credential.token, forHTTPHeaderField: "Authorization")
        let cfg = URLSessionConfiguration.ephemeral
        cfg.httpCookieAcceptPolicy = .never
        cfg.httpShouldSetCookies = false
        cfg.urlCache = nil
        cfg.urlCredentialStorage = nil
        cfg.timeoutIntervalForRequest = 60
        cfg.timeoutIntervalForResource = 300
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv12
        let session = URLSession(configuration: cfg, delegate: RefuseRedirects(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse, http.statusCode == 200, data.count <= maxBytes else { throw SyncError.malformedResponse }
        return data
    }

    public func get(_ path: String, credential: Credential, etag: String? = nil) async throws -> HTTPResponse {
        var h = ["Accept": "application/json", "Authorization": "Bearer " + credential.token]
        if let etag { h["If-None-Match"] = etag }
        return try await transport.send(HTTPRequest(method: "GET", url: try url(for: path), headers: h, body: nil))
    }
}

// MARK: - Credential storage

public struct StoredCredential: Sendable, Equatable {
    public let credential: Credential
    public let deviceID: String
}

public protocol CredentialStore: Sendable {
    func load() throws -> StoredCredential?
    func save(_ c: Credential, deviceID: String) throws
    func remove() throws
}

/// macOS daemon credential: a 0600 file in a 0700 service directory owned by
/// the non-login service account. There is no keychain fallback (REQ-EPT-032/033).
public struct FileCredentialStore: CredentialStore {
    let directory: String
    let owner: uid_t
    /// `owner` is the account that owns the credential (the daemon's service account);
    /// it defaults to the current user.
    public init(directory: String, owner: uid_t = geteuid()) {
        self.directory = directory
        self.owner = owner
    }
    var path: String { directory + "/credential.json" }

    public func load() throws -> StoredCredential? {
        let data: Data
        do {
            data = try PrivateFiles.readPrivate(path, maxBytes: 4096, owner: owner)
        } catch let e as PrivateFiles.Error where e.reason == "not_found" {
            return nil
        } catch let e as PrivateFiles.Error {
            throw SyncError.storage(e.reason)
        }
        guard let o = (try? StrictJSON.parse(data, maxBytes: 4096))?.objectValue, Set(o.keys) == ["token", "device_id"],
            let t = o["token"]?.stringValue, Credential.wellFormed(t), let d = o["device_id"]?.stringValue, d.utf8.count == 36
        else { throw SyncError.invalidCredential }
        return StoredCredential(credential: Credential(token: t), deviceID: d)
    }

    public func save(_ c: Credential, deviceID: String) throws {
        guard Credential.wellFormed(c.token) else { throw SyncError.invalidCredential }
        do {
            try PrivateFiles.ensurePrivateDirectory(directory)
            try PrivateFiles.writeAtomically(JSONValue.object(["token": .string(c.token), "device_id": .string(deviceID)]).canonicalData(), to: path)
        } catch let e as PrivateFiles.Error { throw SyncError.storage(e.reason) }
    }

    public func remove() throws {
        do { try PrivateFiles.remove(path) } catch let e as PrivateFiles.Error { throw SyncError.storage(e.reason) }
    }
}

#if canImport(Security)
/// iOS: Keychain, this-device-only, after first unlock, with a narrow access group (REQ-EPT-040).
public struct KeychainCredentialStore: CredentialStore {
    let service: String
    let accessGroup: String?
    public init(service: String = "uk.co.avltree9798.hachiman.companion.credential", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    func base() -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: "device"]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }

    public func load() throws -> StoredCredential? {
        var q = base()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = out as? Data, let o = (try? StrictJSON.parse(data, maxBytes: 4096))?.objectValue,
            let t = o["token"]?.stringValue, Credential.wellFormed(t), let d = o["device_id"]?.stringValue
        else { throw SyncError.storage("keychain_read") }
        return StoredCredential(credential: Credential(token: t), deviceID: d)
    }

    public func save(_ c: Credential, deviceID: String) throws {
        guard Credential.wellFormed(c.token) else { throw SyncError.invalidCredential }
        let data = JSONValue.object(["token": .string(c.token), "device_id": .string(deviceID)]).canonicalData()
        SecItemDelete(base() as CFDictionary)
        var q = base()
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard SecItemAdd(q as CFDictionary, nil) == errSecSuccess else { throw SyncError.storage("keychain_write") }
    }

    public func remove() throws {
        let s = SecItemDelete(base() as CFDictionary)
        guard s == errSecSuccess || s == errSecItemNotFound else { throw SyncError.storage("keychain_delete") }
    }
}
#endif
