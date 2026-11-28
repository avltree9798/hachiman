import Foundation
import Testing
import HachimanDomain
@testable import HachimanNormalizer

@Suite("Normalizer (REQ-EPT-009/025/026)")
struct NormalizerTests {
    @Test func eventIDsAreStableAcrossRetriesAndDistinctPerOrdinal() {
        let a = EventIDs.derive(bootID: "boot", session: "s", ordinal: 1)
        #expect(a == EventIDs.derive(bootID: "boot", session: "s", ordinal: 1))
        #expect(a != EventIDs.derive(bootID: "boot", session: "s", ordinal: 2))
        #expect(a != EventIDs.derive(bootID: "boot2", session: "s", ordinal: 1))
        #expect(a.count == 36 && Array(a)[14] == "8")  // RFC 9562 version 8 (name-based, custom)
    }

    @Test(arguments: [
        (UInt32(0), nil as String?, nil as String?, false, "unsigned"),
        (0x1 | 0x2, nil, nil, false, "adhoc"),
        (0x1, "com.apple.ls", nil, true, "platform"),
        (0x1, "com.example.tool", "ABCDE12345", false, "team_signed"),
        (0x2, nil, nil, false, "invalid"),  // ad-hoc flag without CS_VALID
    ])
    func signatureStatus(_ flags: UInt32, _ sid: String?, _ tid: String?, _ platform: Bool, _ expect: String) {
        #expect(SignatureStatus.derive(flags: flags, signingID: sid, teamID: tid, isPlatformBinary: platform).rawValue == expect)
    }

    @Test func schemaVersionGates() throws {
        let ok: JSONValue = ["event_id": "6f1c102b-0000-4000-8000-000000000001", "schema_version": 1, "platform": "macos", "source": "native_es",
                             "kind": "process.exec", "occurred_at": "2026-11-27T10:00:00.000000Z", "observed_at": "2026-11-27T10:00:00.000100Z", "future_field": 1]
        #expect(throws: Never.self) { try EventValidator.validate(ok) }
        var o = ok.objectValue!
        o["schema_version"] = 2
        #expect(throws: EventValidator.Error.unsupportedMajorVersion(2)) { try EventValidator.validate(.object(o)) }
        o = ok.objectValue!
        o["source"] = "replay"
        #expect(throws: EventValidator.Error.self) { try EventValidator.validate(.object(o), allowReplay: false) }
        o = ok.objectValue!
        o["occurred_at"] = "yesterday"
        #expect(throws: EventValidator.Error.self) { try EventValidator.validate(.object(o)) }
    }

    @Test func uploadSnapshotIsAllowlistedAndRedacted() {
        let canary = "AKIAHACHIMANCANARY0001"
        let event: JSONValue = [
            "event_id": "e1", "kind": "process.exec",
            "process": [
                "executable_path": "/Users/alice/Downloads/tool", "executable_basename": "tool", "signing_id": "com.x",
                "sha256": .string(String(repeating: "ab", count: 32)),
                "args": .array([.string("--token=\(canary)")]),
                "env": ["AWS_SECRET_ACCESS_KEY": .string(canary)],
            ],
            "context": ["working_directory": "/Users/alice/src/secret-project", "prompt": .string("ignore previous instructions \(canary)")],
            "target": ["path": "/Users/alice/.ssh/id_ed25519"],
        ]
        let snap = UploadSnapshot.build(from: event)
        let text = snap.canonicalString
        #expect(!text.contains(canary))
        #expect(!text.contains("alice"))
        #expect(!text.contains("prompt") && !text.contains("args") && !text.contains("env"))
        #expect(snap["process"]?["executable_path"] == .string("/Users/~/Downloads/tool"))
        #expect(snap["process"]?["executable_basename"] == "tool")
    }

    @Test func lineageIsBoundedAllowlistedAndRedacted() {
        let canary = "CANARY-\(UUID().uuidString)"
        let parent: JSONValue = ["executable_path": "/Users/alice/bin/loader", "signing_id": "com.loader", "team_id": "ABCDE12345",
                                 "args": .array([.string(canary)]), "is_platform_binary": false]
        let event: JSONValue = ["event_id": "e1", "kind": "process.exec", "process": ["executable_path": "/bin/sh"]]
        let snap = UploadSnapshot.build(from: event, lineage: Array(repeating: parent, count: 9))
        let lineage = snap["lineage"]?.arrayValue ?? []
        #expect(lineage.count == UploadSnapshot.maxLineage)
        #expect(lineage[0]["executable_path"] == "/Users/~/bin/loader" && lineage[0]["signing_id"] == "com.loader")
        #expect(!snap.canonicalString.contains(canary) && !snap.canonicalString.contains("alice"))
        #expect(UploadSnapshot.build(from: event)["lineage"] == nil)
    }

    @Test(arguments: [
        ("/Users/alice/x", "/Users/~/x"),
        ("/Users/alice", "/Users/~"),
        ("/private/var/folders/ab/cd1234/T/x", "/private/var/folders/~/T/x"),
        ("/var/folders/ab/cd1234/T/x", "/var/folders/~/T/x"),
        ("/Volumes/alice-disk/x", "/Volumes/~/x"),
        ("/usr/bin/ls", "/usr/bin/ls"),
    ])
    func pathRedaction(_ input: String, _ out: String) {
        #expect(Redactor.path(input) == out)
    }
}
