import Foundation
import Testing
import HachimanDomain
@testable import HachimanResponse

@Suite("Process watch (no Endpoint Security)", .serialized)
struct ProcessWatchTests {
    @Test func readsArgumentsOfARealProcess() throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sleep")
        p.arguments = ["30"]
        try p.run()
        defer { p.terminate() }
        Thread.sleep(forTimeInterval: 0.2)
        #expect(ProcessWatch.arguments(p.processIdentifier) == ["/bin/sleep", "30"])
    }

    @Test func reportsOnlyNewProcesses() throws {
        let w = ProcessWatch()
        let first = w.poll()["processes"]?.arrayValue ?? []
        #expect(first.count > 5)  // the first poll is a full baseline
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sleep")
        p.arguments = ["31"]
        try p.run()
        defer { p.terminate() }
        Thread.sleep(forTimeInterval: 0.2)
        let next = w.poll()["processes"]?.arrayValue ?? []
        let mine = next.first { $0["pid"]?.intValue == Int64(p.processIdentifier) }
        #expect(mine?["executable_path"] == "/bin/sleep" && mine?["args"] == .array(["/bin/sleep", "31"]))
        #expect(mine?["is_platform_binary"] == true && mine?["signing_flags"]?.intValue != nil)
        #expect(next.count < first.count)
    }
}
