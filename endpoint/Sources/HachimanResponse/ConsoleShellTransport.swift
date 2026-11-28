import Foundation
import HachimanDomain
import HachimanSync

/// Live-shell I/O with the console over HTTPS, authenticated as this device.
/// Input is long-polled; every envelope is returned as exact bytes for verification.
public struct ConsoleShellTransport: ShellTransport {
    let api: APIClient
    let credential: Credential
    let sessionID: String

    public init(api: APIClient, credential: Credential, sessionID: String) {
        self.api = api
        self.credential = credential
        self.sessionID = sessionID
    }

    public func pollInput(after: Int64) async throws -> (envelopes: [Data], closed: Bool) {
        let resp = try await api.get("/api/v1/device/shell/\(sessionID)/input?after=\(after)&wait=9", credential: credential)
        guard resp.status == 200, let o = (try? StrictJSON.parse(resp.body, maxBytes: 2 * 1024 * 1024))?.objectValue,
            let items = o["items"]?.arrayValue, items.count <= 64, case .bool(let closed)? = o["closed"]
        else {
            // A session the console no longer knows (404) or a refusal ends the shell.
            if resp.status == 404 || resp.status == 401 || resp.status == 403 { return ([], true) }
            throw SyncError.malformedResponse
        }
        return (items.map { $0.canonicalData() }, closed)
    }

    public func postOutput(seq: Int64, data: Data, eof: Bool, exitCode: Int32?) async throws {
        var body: [String: JSONValue] = ["seq": .int(seq), "data": .string(data.base64EncodedString())]
        if eof { body["eof"] = .bool(true) }
        if let exitCode { body["exit_code"] = .int(Int64(exitCode)) }
        let resp = try await api.post("/api/v1/device/shell/\(sessionID)/output", body: .object(body), credential: credential)
        guard resp.status == 200 else { throw SyncError.malformedResponse }
    }
}
