import Foundation
import HachimanDomain
import HachimanResponse
import HachimanStore

/// Turns two persistence snapshots into normalized events, the same shape the ES
/// sensor produces, so the existing rules (PERS-001) apply unchanged.
public enum PersistenceDiff {
    static func event(_ i: PersistenceItem, kind: String, change: String, nowMicros: Int64) -> JSONValue {
        var p: [String: JSONValue] = ["type": .string(i.type), "plist_path": .string(i.plistPath), "change": .string(change),
                                      "executable_signature_status": .string(i.signatureStatus), "source": "snapshot",
                                      "plist_sha256": .string(i.plistSHA256)]
        if let l = i.label { p["label"] = .string(l) }
        if let e = i.executablePath { p["executable_path"] = .string(e) }
        if let t = i.teamID { p["team_id"] = .string(t) }
        if let h = i.executableSHA256 { p["executable_sha256"] = .string(h) }
        return ["kind": .string(kind), "occurred_at": .string(UTCTimestamp.format(micros: nowMicros)), "persistence": .object(p)]
    }

    public static func events(previous: [PersistenceItem]?, current: [PersistenceItem], nowMicros: Int64) -> [JSONValue] {
        guard let previous else { return [] }  // first snapshot: baseline only
        let old = Dictionary(previous.map { ($0.plistPath, $0) }, uniquingKeysWith: { a, _ in a })
        let new = Dictionary(current.map { ($0.plistPath, $0) }, uniquingKeysWith: { a, _ in a })
        var out: [JSONValue] = []
        for i in current.sorted(by: { $0.plistPath < $1.plistPath }) {
            if let o = old[i.plistPath] {
                if o != i { out.append(event(i, kind: "persistence.add", change: "modified", nowMicros: nowMicros)) }
            } else {
                out.append(event(i, kind: "persistence.add", change: "created", nowMicros: nowMicros))
            }
        }
        for o in previous.sorted(by: { $0.plistPath < $1.plistPath }) where new[o.plistPath] == nil {
            out.append(event(o, kind: "persistence.remove", change: "removed", nowMicros: nowMicros))
        }
        return out
    }
}

/// Polls the root responder for a persistence snapshot, diffs it against the last
/// one (kept in the daemon's private store) and feeds changes to detection.
public actor PersistenceMonitor {
    static let settingKey = "persistence.snapshot"
    let store: LocalStore
    let pipeline: DetectionPipeline
    let fetch: @Sendable () async -> [PersistenceItem]?

    public init(store: LocalStore, pipeline: DetectionPipeline, fetch: @escaping @Sendable () async -> [PersistenceItem]?) {
        self.store = store
        self.pipeline = pipeline
        self.fetch = fetch
    }

    /// Returns the number of change events ingested.
    @discardableResult
    public func poll(nowMicros: Int64) async -> Int {
        guard let current = await fetch() else { return 0 }  // responder unavailable: keep the old baseline
        let previous = (try? store.setting(Self.settingKey)).flatMap { try? JSONDecoder().decode([PersistenceItem].self, from: Data($0.utf8)) }
        let events = PersistenceDiff.events(previous: previous, current: current, nowMicros: nowMicros)
        if !events.isEmpty { try? await pipeline.ingestLocal(events, source: "snapshot", nowMicros: nowMicros) }
        if let d = try? JSONEncoder().encode(current) { try? store.setSetting(Self.settingKey, String(decoding: d, as: UTF8.self)) }
        return events.count
    }
}
