import Foundation
import HachimanDomain

/// Turns the responder's new-process reports into `process.exec` events (the shape the
/// ES sensor produces), so the same rules run, plus `process.args_text` for the
/// behaviour rules that need a command line. Arguments stay in memory for evaluation:
/// the pipeline never stores or uploads them.
public enum ProcessEvents {
    /// A stable per-instance version from the start time (so parent links survive across polls).
    static func pidVersion(_ start: Int64) -> Int64 { (start / 1000) & 0x7fff_ffff }

    public static func events(from snapshot: JSONValue) -> [JSONValue] {
        (snapshot["processes"]?.arrayValue ?? []).compactMap { p in
            guard let pid = p["pid"]?.intValue, let start = p["start_time"]?.intValue, let path = p["executable_path"]?.stringValue else { return nil }
            var proc: [String: JSONValue] = [
                "pid": .int(pid), "pid_version": .int(pidVersion(start)), "start_time": .int(start),
                "executable_path": .string(path), "executable_basename": .string((path as NSString).lastPathComponent),
                "is_platform_binary": p["is_platform_binary"] ?? false,
            ]
            for k in ["uid", "signing_id", "team_id", "signing_flags", "sha256"] { if let v = p[k] { proc[k] = v } }
            if let args = p["args"]?.arrayValue {
                proc["args_text"] = .string(String(args.compactMap(\.stringValue).joined(separator: " ").prefix(2048)))
            }
            var e: [String: JSONValue] = ["kind": "process.exec", "occurred_at": .string(UTCTimestamp.format(micros: start)), "process": .object(proc)]
            if let ppid = p["ppid"]?.intValue, let ps = p["ppid_start_time"]?.intValue {
                e["actor"] = ["pid": .int(ppid), "pid_version": .int(pidVersion(ps))]
            }
            return .object(e)
        }
    }
}

/// Polls the root responder for new processes every few seconds.
///
/// While the Endpoint Security sensor is healthy it already reports every process start, so
/// polled starts are evaluated only against rules that need a command line (`process.args`),
/// which the sensor doesn't capture. Everything else would otherwise alert twice.
public actor ProcessPoller {
    public static let argumentCapability = "process.args"
    let pipeline: DetectionPipeline
    let fetch: @Sendable () async -> JSONValue?
    let sensorCoversProcesses: @Sendable () async -> Bool
    public private(set) var dropped: Int64 = 0
    /// Polls made in each mode, for status and tests.
    public private(set) var fullPolls = 0
    public private(set) var argumentOnlyPolls = 0

    public init(pipeline: DetectionPipeline, fetch: @escaping @Sendable () async -> JSONValue?,
                sensorCoversProcesses: @escaping @Sendable () async -> Bool = { false }) {
        self.pipeline = pipeline
        self.fetch = fetch
        self.sensorCoversProcesses = sensorCoversProcesses
    }

    @discardableResult
    public func poll(nowMicros: Int64) async -> Int {
        guard let snap = await fetch() else { return 0 }
        dropped += snap["dropped"]?.intValue ?? 0
        let events = ProcessEvents.events(from: snap)
        let covered = await sensorCoversProcesses()
        if covered { argumentOnlyPolls += 1 } else { fullPolls += 1 }
        if !events.isEmpty {
            try? await pipeline.ingestLocal(events, source: "poll", nowMicros: nowMicros,
                                            onlyRulesNeeding: covered ? Self.argumentCapability : nil)
        }
        return events.count
    }
}
