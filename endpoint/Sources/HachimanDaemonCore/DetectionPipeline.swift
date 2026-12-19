import CryptoKit
import Foundation
import HachimanCorrelation
import HachimanDomain
import HachimanIPC
import HachimanNormalizer
import HachimanRules
import HachimanStore

public enum PipelineError: Error, Sendable, Equatable {
    case replaySourceRejected
    case batchRejected(String)
}

/// Daemon-side normalisation, correlation, detection and persistence
/// (REQ-ARC-002, REQ-DET-009). It is an actor, so all mutable correlation and
/// rule state is serialised (REQ-EPT-001). Every step is replay-safe: event
/// IDs are stable, events insert-or-ignore, and occurrences are unique per
/// original event. An acknowledgement is returned only after the store commits.
public actor DetectionPipeline {
    let store: LocalStore
    let deviceID: String
    let platform: Platform
    let engines: [RuleEngine]
    var iocs: IOCLookup
    let iocDigestSets: [String: Set<String>]
    let agents: AgentIdentities
    let selfProcesses: Set<ProcessKey>
    let toolMapper = ToolFamilyMapper()
    var graph = ProcessGraph(capacity: 50_000)
    var receiver = BatchReceiver()
    var productionMode = false
    /// Console policy: rules switched off and severity overrides (signed, verified by PolicyApplier).
    var disabledRules: Set<String> = []
    var severityOverrides: [String: Severity] = [:]

    public init(
        store: LocalStore, rules: [Rule], deviceID: String, iocs: IOCLookup, iocSets: [String: Set<String>] = [:],
        capabilities: Set<String>, agents: AgentIdentities, selfProcesses: Set<ProcessKey>, platform: Platform
    ) {
        self.store = store
        self.deviceID = deviceID
        self.platform = platform
        self.iocs = iocs
        self.iocDigestSets = iocSets
        self.agents = agents
        self.selfProcesses = selfProcesses
        engines = rules.filter { $0.platforms.contains(platform) && $0.enabledByDefault }.map {
            RuleEngine(rule: $0, capabilities: capabilities, iocs: iocs)
        }
    }

    public func setProductionMode(_ on: Bool) { productionMode = on }

    /// Replaces the indicator sets (e.g. after downloading the deployment's malware hash list).
    public func updateIOCs(_ lookup: IOCLookup) {
        iocs = lookup
        for e in engines { e.updateIOCs(lookup) }
    }

    /// Applies a verified console policy. Unknown severities are ignored, never guessed.
    public func applyPolicy(disabledRules: Set<String>, severityOverrides: [String: String]) {
        self.disabledRules = disabledRules
        self.severityOverrides = severityOverrides.compactMapValues { Severity(rawValue: $0) }
    }
    public var receiverStats: BatchReceiver.Stats { receiver.stats }

    // MARK: Batches

    public func ingest(_ batch: EventBatch, nowMicros: Int64, source: String = "native_es") throws -> BatchAck {
        if productionMode, source == "replay" { throw PipelineError.replaySourceRejected }
        switch receiver.classify(batch) {
        case .duplicate:
            receiver.noteDuplicate()
            return BatchAck(session: batch.session, lastOrdinal: batch.lastOrdinal)  // re-ack, never reprocess
        case .reject(let why):
            try store.incrementCounter("ipc_batches_rejected", nowMicros: nowMicros)
            throw PipelineError.batchRejected(String(describing: why))
        case let .process(gapBefore):
            if gapBefore > 0 { try store.incrementCounter("events_lost", by: Int(clamping: gapBefore), nowMicros: nowMicros) }
        }
        for (i, raw) in batch.events.enumerated() {
            let ordinal = batch.firstOrdinal + UInt64(i)
            try process(raw, ordinal: ordinal, batch: batch, source: source, nowMicros: nowMicros)
        }
        try store.saveCheckpoint(source: source, session: batch.session, lastSequence: batch.lastOrdinal,
                                 gaps: receiver.stats.gapEvents, nowMicros: nowMicros)
        receiver.committed(batch)
        return BatchAck(session: batch.session, lastOrdinal: batch.lastOrdinal)
    }

    /// Command lines are evaluated in memory only; they are never written to the local store.
    static func withoutArguments(_ event: JSONValue) -> JSONValue {
        guard case .object(var e) = event, case .object(var p)? = e["process"], p["args_text"] != nil else { return event }
        p.removeValue(forKey: "args_text")
        e["process"] = .object(p)
        return .object(e)
    }

    static func key(_ p: JSONValue?, boot: String) -> ProcessKey? {
        guard let pid = p?["pid"]?.intValue, let ver = p?["pid_version"]?.intValue,
            let pid32 = Int32(exactly: pid), let ver32 = Int32(exactly: ver)
        else { return nil }
        return ProcessKey(bootID: boot, pid: pid32, pidVersion: ver32)
    }

    /// Events produced on this Mac outside the ES sensor (e.g. persistence snapshots).
    /// Each event's ID is derived from its content, so re-ingesting the same snapshot is a no-op.
    func alertCountForScan() throws -> Int { try store.alertCount() }

    var lastLocalDigest: String?
    func lastEventIDForTesting() -> String? { lastLocalDigest }

    /// `onlyRulesNeeding`: evaluate only rules that declare this capability (e.g. `process.args` while the
    /// ES sensor already covers every other process rule, so polled starts aren't counted twice).
    public func ingestLocal(_ events: [JSONValue], source: String, nowMicros: Int64, onlyRulesNeeding: String? = nil) throws {
        for raw in events {
            guard raw.objectValue?["kind"]?.stringValue != nil else {
                try store.incrementCounter("events_decode_rejected", nowMicros: nowMicros)
                continue
            }
            let digest = SHA256.hash(data: raw.canonicalData()).prefix(16).map { String(format: "%02x", $0) }.joined()
            lastLocalDigest = digest
            let id = "\(source)-\(digest)"
            guard try !store.eventExists(id) else { continue }
            try process(raw, eventID: id, boot: "local", source: source, nowMicros: nowMicros, onlyRulesNeeding: onlyRulesNeeding)
        }
    }

    func process(_ raw: JSONValue, ordinal: UInt64, batch: EventBatch, source: String, nowMicros: Int64) throws {
        try process(raw, eventID: EventIDs.derive(bootID: batch.bootID, session: batch.session, ordinal: ordinal), boot: batch.bootID,
                    source: source, nowMicros: nowMicros)
    }

    func process(_ raw: JSONValue, eventID: String, boot: String, source: String, nowMicros: Int64, onlyRulesNeeding: String? = nil) throws {
        guard var e = raw.objectValue, let kind = e["kind"]?.stringValue else {
            try store.incrementCounter("events_decode_rejected", nowMicros: nowMicros)
            return
        }
        let procKey = Self.key(e["process"], boot: boot)

        // Secondary self-write guard: suppress before persistence, counted apart from loss (REQ-EPT-008a).
        if kind.hasPrefix("file."), let k = procKey, selfProcesses.contains(k) {
            try store.incrementCounter("self_events_suppressed", nowMicros: nowMicros)
            return
        }

        guard let occurredText = e["occurred_at"]?.stringValue, let occurred = UTCTimestamp.parseMicros(occurredText) else {
            try store.incrementCounter("events_decode_rejected", nowMicros: nowMicros)
            return
        }
        e["event_id"] = .string(eventID)
        e["schema_version"] = 1
        e["platform"] = .string(platform.rawValue)
        e["source"] = .string(source)
        e["device_id"] = .string(deviceID)
        e["boot_id"] = .string(boot)
        e["observed_at"] = .string(UTCTimestamp.format(micros: nowMicros))

        var ancestry: HachimanRules.Ancestry?
        if var p = e["process"]?.objectValue, let k = procKey {
            p["instance_id"] = .string(k.instanceID)
            let flags = p["signing_flags"]?.intValue.flatMap { UInt32(exactly: $0) }
            p["signature_status"] = .string(
                SignatureStatus.derive(flags: flags, signingID: p["signing_id"]?.stringValue, teamID: p["team_id"]?.stringValue,
                                       isPlatformBinary: p["is_platform_binary"]?.boolValue ?? false).rawValue)
            let info = ExecutableInfo(
                path: p["executable_path"]?.stringValue ?? "", signingID: p["signing_id"]?.stringValue, teamID: p["team_id"]?.stringValue,
                isPlatformBinary: p["is_platform_binary"]?.boolValue ?? false, cdhash: p["cdhash"]?.stringValue, sha256: p["sha256"]?.stringValue)
            switch kind {
            case "process.exec":
                let parent = Self.key(e["actor"], boot: boot) ?? Self.key(p["parent"], boot: boot)
                graph.observeExec(k, parent: parent, exec: info, atMicros: occurred, rootOfTrust: k.pid == 1)
                let script = e["context"]?["script_path"]?.stringValue
                if let fam = toolMapper.family(executablePath: info.path, scriptPath: script) { p["tool_family"] = .string(fam.rawValue) }
                let identity = info.sha256.map { "sha256:\($0)" } ?? info.cdhash.map { "cdhash:\($0)" } ?? "path:\(info.path)"
                p["is_newly_observed"] = .bool(try store.markExecutableSeen(identity, atMicros: occurred))
                let anc = graph.ancestry(of: k, maxDepth: 32)
                ancestry = HachimanRules.Ancestry(chain: anc.chain, complete: anc.complete)
                var ctx = e["context"]?.objectValue ?? [:]
                ctx.removeValue(forKey: "script_path")  // only used for tool identity; not persisted as argv
                if let a = agents.attribute(anc) {
                    ctx["tool_attribution"] = ["agent": .string(a.agent), "confidence": .string(a.confidence.rawValue), "source": .string(a.source)]
                }
                if let fam = ancestry?.chain.lazy.compactMap({ $0["tool_family"]?.stringValue }).first {
                    ctx["package_ancestry"] = ["tool_family": .string(fam)]
                }
                if !ctx.isEmpty { e["context"] = .object(ctx) } else { e.removeValue(forKey: "context") }
            case "process.fork":
                let parent = Self.key(e["actor"], boot: boot)
                graph.observeExec(k, parent: parent, exec: info, atMicros: occurred)
            case "process.exit":
                graph.observeExit(k, atMicros: occurred)
            default: break
            }
            e["process"] = .object(p)
        }
        e.removeValue(forKey: "actor")

        let event = JSONValue.object(e)
        let matched = try evaluate(event, ancestry: ancestry, eventID: eventID, occurred: occurred, nowMicros: nowMicros, onlyRulesNeeding: onlyRulesNeeding)
        // Polled process starts are many and mostly routine: keep only the ones a rule matched.
        if source == "poll" || source == "scan", !matched { return }
        // Credential-file opens are mostly the owning app at work: keep only the suspicious ones.
        if kind == "file.open", !matched { return }
        try store.insertEvent(id: eventID, occurredAt: occurred, observedAt: nowMicros, kind: kind, processInstanceID: procKey?.instanceID,
                              payload: Self.withoutArguments(event), priority: matched ? 1 : 0)
    }

    /// Evaluates all engines and records matches. Returns true if any rule matched.
    func evaluate(_ event: JSONValue, ancestry: HachimanRules.Ancestry?, eventID: String, occurred: Int64, nowMicros: Int64,
                  onlyRulesNeeding: String? = nil) throws -> Bool {
        var matched = false
        for engine in engines where !disabledRules.contains(engine.rule.id) {
            if let cap = onlyRulesNeeding, !engine.rule.requiredCapabilities.contains(cap) { continue }
            let out = engine.process(event: event, ancestry: ancestry)
            guard out.result == .match else { continue }
            matched = true
            let r = engine.rule
            let snapshot = UploadSnapshot.build(from: event, lineage: ancestry?.chain ?? [])
            _ = try store.recordMatch(
                MatchRecord(
                    ruleID: r.id, ruleVersion: r.version, severity: severityOverrides[r.id] ?? r.severity, confidence: r.confidence, summary: r.title,
                    deviceID: deviceID, originalEventID: out.evidence.last ?? eventID, occurredAtMicros: occurred,
                    dedupWindowSeconds: r.dedupWindowSeconds, identities: identities(for: r, event: event),
                    evidence: [EvidenceSnapshot(eventID: eventID, json: snapshot.canonicalString)], coverage: nil),
                nowMicros: nowMicros)
        }
        return matched
    }

    /// Typed identities for fingerprints and aliases (DET-EXEC-002). Equivalence
    /// comes only from typed digests (CDHash preferred), never from a name or path.
    func identities(for rule: Rule, event: JSONValue) -> [String] {
        var ids: [String] = []
        if let c = event.resolve("process.cdhash")?.stringValue, iocs.containsDigest(c) { ids.append("cdhash:\(c)") }
        if let s = event.resolve("process.sha256")?.stringValue, iocs.containsDigest(s) { ids.append("sha256:\(s)") }
        if !ids.isEmpty { return ids }
        for f in ["target.path", "persistence.executable_path", "persistence.url", "security.xprotect.malware_identifier",
                  "security.tcc.service", "tamper.reason", "network.remote_host", "network.remote_address", "url.hostname", "process.executable_path", "kind"] {
            if let v = event.resolve(f)?.stringValue { return ["\(f):\(v)"] }
        }
        return ["rule:\(rule.id)"]
    }

    // MARK: Hash enrichment (REQ-EPT-014)

    /// Joins a verified SHA-256 to its original exec event and re-evaluates it.
    /// The join is idempotent: duplicate deliveries and repeated matches never
    /// add occurrences. Evidence arriving after the original expired is a
    /// coverage gap, not a negative verdict.
    public func ingestHashEnrichment(originalEventID: String, sha256: String, nowMicros: Int64) throws {
        guard SHA256Digest(hex: sha256) != nil else {
            try store.incrementCounter("enrichment_rejected", nowMicros: nowMicros)
            return
        }
        guard let original = try store.eventPayload(id: originalEventID), var e = original.objectValue, var p = e["process"]?.objectValue,
            e["kind"] == "process.exec", let occurredText = e["occurred_at"]?.stringValue, let occurred = UTCTimestamp.parseMicros(occurredText)
        else {
            try store.incrementCounter("enrichment_after_expiry", nowMicros: nowMicros)
            return
        }
        if let existing = p["sha256"]?.stringValue, existing != sha256 {
            try store.incrementCounter("enrichment_identity_conflict", nowMicros: nowMicros)
            return  // never overwrite a verified digest with a different one
        }
        p["sha256"] = .string(sha256)
        e["process"] = .object(p)
        e["enrichment"] = ["algorithm": "sha256", "status": "verified", "source_exec_event_id": .string(originalEventID)]
        let updated = JSONValue.object(e)
        let matched = try evaluate(updated, ancestry: nil, eventID: originalEventID, occurred: occurred, nowMicros: nowMicros)
        try store.updateEventPayload(id: originalEventID, payload: updated, priority: matched ? 1 : 0)
    }
}
