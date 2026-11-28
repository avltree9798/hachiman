import Foundation
import HachimanActions
import HachimanDomain
import HachimanRules

/// Keeps the deployment's known-malware hash list on this Mac and in the rule
/// engine: EXEC-003 (a running program) and FILE-001 (a file on disk) match it
/// locally. Pages are signed with the pinned console key and bound to this device;
/// a failed or partial download keeps the previous list.
public actor MalwareHashes {
    public static let maxHashes = 60_000
    static let maxPages = 20
    static let refresh: TimeInterval = 6 * 3600
    let link: FleetLink
    let pipeline: DetectionPipeline
    let path: String
    var lastFetch: Date?
    public private(set) var count = 0

    public init(link: FleetLink, pipeline: DetectionPipeline, path: String) {
        self.link = link
        self.pipeline = pipeline
        self.path = path
    }

    static func lookup(_ hashes: Set<String>) -> IOCLookup { IOCLookup(sets: ["exec-sha256": hashes, "file-sha256": hashes]) }

    /// Loads the list saved by the last successful download.
    public func loadSaved() async {
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return }
        let hashes = Set(text.split(separator: "\n").map(String.init).filter { $0.utf8.count == 64 && $0.utf8.allSatisfy(Hex.isLowerHex) }.prefix(Self.maxHashes))
        count = hashes.count
        await pipeline.updateIOCs(Self.lookup(hashes))
    }

    /// Downloads the current list when due. Returns the number of hashes now loaded, or nil if nothing changed.
    @discardableResult
    public func sync(now: Date = Date(), force: Bool = false) async -> Int? {
        if !force, let last = lastFetch, now.timeIntervalSince(last) < Self.refresh { return nil }
        guard let deviceID = await link.enrolledDeviceID, let pin = try? await link.ensureActionPin() else { return nil }
        lastFetch = now
        let verifier = ListVerifier(pin: pin, deviceID: deviceID)
        var hashes = Set<String>()
        var after = ""
        for _ in 0..<Self.maxPages {
            guard let env = try? await link.malwarePage(after: after),
                let page = try? verifier.verifyHashPage(env, after: after, nowMicros: UTCTimestamp.micros(now))
            else { return nil }  // keep the previous list
            hashes.formUnion(page.hashes.prefix(Self.maxHashes - hashes.count))
            guard let next = page.next, hashes.count < Self.maxHashes else { break }
            after = next
        }
        let text = hashes.sorted().joined(separator: "\n")
        let tmp = path + ".tmp"
        guard FileManager.default.createFile(atPath: tmp, contents: Data(text.utf8), attributes: [.posixPermissions: 0o600]),
            rename(tmp, path) == 0
        else { return nil }
        count = hashes.count
        await pipeline.updateIOCs(Self.lookup(hashes))
        return hashes.count
    }
}

/// Files in likely drop locations, hashed by the root responder, become `file.observed`
/// events for FILE-001. Only matches are kept (the pipeline drops unmatched scan events).
public enum FileScanEvents {
    public static func events(from snapshot: JSONValue, nowMicros: Int64) -> [JSONValue] {
        (snapshot["files"]?.arrayValue ?? []).compactMap { f in
            guard let path = f["path"]?.stringValue, let sha = f["sha256"]?.stringValue else { return nil }
            return ["kind": "file.observed", "occurred_at": .string(UTCTimestamp.format(micros: nowMicros)),
                    "target": ["path": .string(path), "sha256": .string(sha), "action": "scan"]]
        }
    }
}

public actor FileScanner {
    let pipeline: DetectionPipeline
    let fetch: @Sendable () async -> JSONValue?
    public private(set) var lastScan: (at: Date, files: Int, incomplete: Bool)?

    public init(pipeline: DetectionPipeline, fetch: @escaping @Sendable () async -> JSONValue?) {
        self.pipeline = pipeline
        self.fetch = fetch
    }

    /// Runs a scan now. Returns a summary (also the result of the console's scan_files action).
    public func scan(nowMicros: Int64) async -> JSONValue {
        guard let snap = await fetch() else { return ["status": "responder_unavailable"] }
        let events = FileScanEvents.events(from: snap, nowMicros: nowMicros)
        let before = (try? await pipeline.alertCountForScan()) ?? 0
        if !events.isEmpty { try? await pipeline.ingestLocal(events, source: "scan", nowMicros: nowMicros) }
        let after = (try? await pipeline.alertCountForScan()) ?? before
        lastScan = (Date(), events.count, snap["incomplete"]?.boolValue ?? false)
        return ["status": "ok", "files_hashed": .int(Int64(events.count)), "matches": .int(Int64(max(0, after - before))),
                "skipped": snap["skipped"] ?? .null, "incomplete": snap["incomplete"] ?? false]
    }
}
