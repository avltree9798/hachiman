import Foundation
import HachimanDomain
import HachimanPolicy
import HachimanThreatIntel

/// Keeps the malicious-domain data current from the public signed channel
/// (REQ-UPD-001). Works without fleet enrolment and sends nothing about the device.
/// Downloads are untrusted: data is installed only after the signed history, the
/// bundled root key and the content digest all check out. On any failure the last
/// verified data stays in use.
@MainActor
final class ThreatDataUpdater {
    enum Outcome: Equatable {
        case notConfigured, skipped, upToDate, updated(Int), failed(String)
        var message: String? {
            switch self {
            case .notConfigured: "Threat data updates aren't set up in this build."
            case .skipped: nil
            case .upToDate: "Threat data is up to date."
            case .updated(let n): "Updated: \(n.formatted()) malicious domains."
            case .failed(let why): "Couldn't update threat data (\(why)). The last verified data stays in use."
            }
        }
    }

    static let minInterval: TimeInterval = 6 * 3600
    static let githubAssetHosts: Set<String> = ["objects.githubusercontent.com", "release-assets.githubusercontent.com"]
    private let lastCheckKey = "intel.last_check"
    let trust: IntelTrust?

    init() {
        trust = Bundle.main.url(forResource: "intel-trust", withExtension: "json")
            .flatMap { try? Data(contentsOf: $0) }.flatMap { try? IntelTrust.load($0) } ?? nil
    }

    private var stateURL: URL? {
        try? FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            .appending(path: "intel-chain.json")
    }

    private func loadState(_ trust: IntelTrust) -> ChainState {
        guard let url = stateURL, let data = try? Data(contentsOf: url), let s = try? ChainState.decode(data),
            s.channel == trust.channel, s.scope == trust.scope, s.rootKeys == trust.rootKeys
        else { return trust.initialState }  // first run, or the app now trusts a different root
        return s
    }

    func update(force: Bool) async -> Outcome {
        guard let trust, let base = trust.baseURL, let host = base.host else { return .notConfigured }
        let last = UserDefaults.standard.double(forKey: lastCheckKey)
        if !force, Date().timeIntervalSince1970 - last < Self.minInterval { return .skipped }
        UserDefaults.standard.set(Date().timeIntervalSince1970, forKey: lastCheckKey)

        let fetcher = BoundedFetcher(allowedHosts: Set([host]).union(host == "github.com" ? Self.githubAssetHosts : []))
        let history: Data, content: Data
        do {
            history = try await fetcher.get(base.appending(path: IntelSync.historyFile), maxBytes: IntelSync.maxHistoryBytes)
            content = try await fetcher.get(base.appending(path: IntelSync.contentFile), maxBytes: ChainVerifier.maxBundleBytes)
        } catch {
            return .failed("offline or unavailable")
        }
        let now = UTCTimestamp.micros(Date())
        let state = loadState(trust)
        let result: (state: ChainState, bundle: ActiveBundle)
        do {
            result = try IntelSync.update(state, history: history, content: content, nowMicros: now, agentVersion: FleetModel.agentVersion)
        } catch let e as ChainError {
            return .failed("verification failed: \(e.code.rawValue)")
        } catch {
            return .failed("verification failed")
        }
        guard let pack = try? IOCPack.load(result.bundle.content, nowMicros: now) else { return .failed("invalid data") }
        let count = pack.sets[SharedIndicators.setID]?.entries.count ?? 0
        if result.state.digest == state.digest, FileManager.default.fileExists(atPath: SharedIndicators.packURL?.path ?? "") {
            return .upToDate
        }
        guard let packURL = SharedIndicators.packURL, let stateURL, let encoded = try? result.state.encoded() else { return .failed("storage unavailable") }
        do {
            // Background refresh can run while the phone is locked, hence "until first unlock".
            try result.bundle.content.write(to: packURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            try encoded.write(to: stateURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch {
            return .failed("storage unavailable")
        }
        return .updated(count)
    }
}

/// HTTPS GET with a size cap that refuses redirects to any host outside the allowlist.
final class BoundedFetcher: NSObject, URLSessionTaskDelegate, Sendable {
    enum Failure: Error { case status, tooLarge, insecure }
    let allowedHosts: Set<String>

    init(allowedHosts: Set<String>) { self.allowedHosts = allowedHosts }

    func get(_ url: URL, maxBytes: Int) async throws -> Data {
        guard url.scheme == "https", let h = url.host, allowedHosts.contains(h) else { throw Failure.insecure }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 60
        config.httpAdditionalHeaders = ["User-Agent": "Hachiman"]  // nothing identifying the device
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let (data, resp) = try await session.data(from: url)
        guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else { throw Failure.status }
        guard data.count <= maxBytes else { throw Failure.tooLarge }
        return data
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? {
        guard let u = request.url, u.scheme == "https", let h = u.host, allowedHosts.contains(h) else { return nil }
        return request
    }
}
