import Darwin
import Foundation
import HachimanIPC
import HachimanResponse

// hachimanctl: the local control tool. It talks only to the daemon's
// authenticated UI service (privileged lookup + pinned daemon signature). It
// needs no FDA, and changes are authorised by the daemon (admin group). It
// has no arbitrary command, path or SQL operations.

let usage = """
    usage: hachimanctl status
           hachimanctl alerts [open|acknowledged|resolved|false_positive]
           hachimanctl export [json|csv]
           hachimanctl fleet status
           hachimanctl fleet configure --base-url https://console.example.com
           hachimanctl fleet enrol --token-file PATH   (use - to read the token from stdin)
           hachimanctl fleet unenrol
           sudo hachimanctl fleet repin    (trust the console's new signing key after it was replaced)
           hachimanctl shell status
           sudo hachimanctl shell allow    (let console admins open a recorded live shell on this Mac)
           sudo hachimanctl shell deny

    """

func fail(_ msg: String, _ code: Int32 = 64) -> Never {
    FileHandle.standardError.write(Data((msg.hasSuffix("\n") ? msg : msg + "\n").utf8))
    exit(code)
}

/// Reads the one-time enrolment token from stdin or an owner-only regular file.
/// It's never taken from argv (visible in ps and shell history) or the environment.
func readToken(_ path: String) -> String {
    var data = Data()
    if path == "-" {
        data = FileHandle.standardInput.readData(ofLength: 1024)
    } else {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { fail("hachimanctl: can't open token file (symlinks aren't accepted)") }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_uid == geteuid(), (st.st_mode & 0o077) == 0, st.st_size <= 1024 else {
            fail("hachimanctl: token file must be a regular file owned by you with mode 0600")
        }
        data = FileHandle(fileDescriptor: fd).readData(ofLength: 1024)
    }
    let t = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    guard FleetToken(t) != nil else { fail("hachimanctl: that doesn't look like an enrolment token (hme_…)") }
    return t
}

func jsonString(_ s: String) -> String {
    var out = "\""
    for u in s.unicodeScalars {
        switch u {
        case "\"": out += "\\\""
        case "\\": out += "\\\\"
        default: out += u.value < 0x20 ? String(format: "\\u%04x", u.value) : String(u)
        }
    }
    return out + "\""
}

func request(for args: [String]) -> String? {
    switch (args.first, args.dropFirst().first) {
    case ("status"?, nil): return #"{"v":1,"method":"status"}"#
    case ("alerts"?, let s):
        guard let s else { return #"{"v":1,"method":"list_alerts","limit":50}"# }
        guard ["open", "acknowledged", "resolved", "false_positive"].contains(s) else { return nil }
        return #"{"v":1,"method":"list_alerts","status":"\#(s)","limit":50}"#
    case ("export"?, let f):
        let fmt = f ?? "json"
        guard ["json", "csv"].contains(fmt) else { return nil }
        return #"{"v":1,"method":"export_alerts","format":"\#(fmt)"}"#
    case ("fleet"?, "status"?): return #"{"v":1,"method":"fleet_status"}"#
    case ("fleet"?, "unenrol"?): return #"{"v":1,"method":"fleet_unenrol"}"#
    case ("fleet"?, "configure"?):
        guard args.count == 4, args[2] == "--base-url" else { return nil }
        return #"{"v":1,"method":"fleet_configure","base_url":\#(jsonString(args[3]))}"#
    case ("fleet"?, "enrol"?):
        guard args.count == 4, args[2] == "--token-file" else { return nil }
        return #"{"v":1,"method":"fleet_enrol","token":\#(jsonString(readToken(args[3])))}"#
    default: return nil
    }
}

/// Live-shell opt-in. Local and root-only by design: the console can never turn it on.
func shellCommand(_ args: [String]) -> Never {
    let optIn = ShellOptIn()
    switch args.dropFirst().first {
    case "status"?:
        print(optIn.isAllowed ? "live shell: allowed on this Mac (the group policy must also allow it)" : "live shell: not allowed on this Mac")
        exit(0)
    case "allow"?:
        guard geteuid() == 0 else { fail("hachimanctl: run with sudo to allow live shell", 77) }
        let fd = open(ShellOptIn.defaultPath, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o644)
        guard fd >= 0, fchown(fd, 0, 0) == 0, fchmod(fd, 0o644) == 0 else { fail("hachimanctl: couldn't write \(ShellOptIn.defaultPath)", 74) }
        close(fd)
        print("live shell allowed. Admins can open recorded sessions when this Mac's group policy also allows it. Undo with: sudo hachimanctl shell deny")
        exit(0)
    case "deny"?:
        guard geteuid() == 0 else { fail("hachimanctl: run with sudo to deny live shell", 77) }
        guard unlink(ShellOptIn.defaultPath) == 0 || errno == ENOENT else { fail("hachimanctl: couldn't remove \(ShellOptIn.defaultPath)", 74) }
        print("live shell denied. Any running session ends at its next input.")
        exit(0)
    default:
        fail(usage)
    }
}

/// Re-pins the console's command-signing key on this Mac: the daemon's copy and the
/// root components' copies (responder, network filter). Root-only and local, so the
/// console can never make a Mac trust a different key by itself.
func repinCommand(_ args: [String]) -> Never {
    guard geteuid() == 0 else { fail("hachimanctl: run with sudo to re-pin the console's signing key", 77) }
    guard args.count == 2 || (args.count == 3 && args[2] == "--yes") else { fail(usage) }
    if args.count == 2 {
        print("""
            This Mac only runs console commands signed by the key it stored when it first connected.
            Re-pin only if you deliberately replaced the console's signing key (ACTION_SIGNING_KEY).
            The new key is fetched from the console over this Mac's authenticated connection.
            Type yes to continue:
            """, terminator: " ")
        guard readLine()?.trimmingCharacters(in: .whitespaces) == "yes" else { fail("hachimanctl: cancelled; nothing changed", 1) }
    }
    guard let team = XPCClientConfiguration.bundleTeamID(), let xpc = XPCClientConfiguration.forMainBundle(service: XPCServices.ui) else {
        fail("hachimanctl: this build has no pinned daemon identity (HachimanTeamID); refusing to connect", 78)
    }
    let (code, reply) = exchange(xpc, payload: Data(#"{"v":1,"method":"fleet_repin"}"#.utf8), echo: false)
    guard code == 0, let o = (try? JSONSerialization.jsonObject(with: reply ?? Data())) as? [String: Any], o["ok"] as? Bool == true,
        let newFP = o["new_fingerprint"] as? String, let keyID = o["key_id"] as? String
    else {
        let why = ((try? JSONSerialization.jsonObject(with: reply ?? Data())) as? [String: Any])?["error"] as? String ?? "daemon unavailable"
        fail("hachimanctl: couldn't fetch the console's key (\(why)); nothing changed", 1)
    }
    // The root components re-pin from the daemon on their next command.
    let rootCopies = [
        ("responder", "/Library/Application Support/Hachiman/Responder/trust.json"),
        ("network filter", "/private/var/root/Library/Group Containers/\(team).\(HachimanIdentity.prefix)/NetworkFilter/trust.json"),
    ]
    var reset: [String] = []
    for (name, path) in rootCopies where unlink(path) == 0 { reset.append(name) }
    let old = o["old_fingerprint"] as? String ?? "none"
    print("console key \(keyID): \(newFP)")
    print(o["changed"] as? Bool == true ? "previously trusted:   \(old)  -> replaced" : "unchanged: this Mac already trusted this key")
    print(reset.isEmpty ? "root components: nothing stored yet" : "root components reset: \(reset.joined(separator: ", ")) (they re-pin on their next command)")
    exit(0)
}

let cliArgs = Array(CommandLine.arguments.dropFirst())
if cliArgs.first == "shell" { shellCommand(cliArgs) }
if cliArgs.first == "fleet", cliArgs.dropFirst().first == "repin" { repinCommand(cliArgs) }
guard let payload = request(for: cliArgs) else { fail(usage) }

// Privileged lookup + pinned daemon signature; refuses to connect without a build-time Team ID.
guard let xpc = XPCClientConfiguration.forMainBundle(service: XPCServices.ui) else {
    fail("hachimanctl: this build has no pinned daemon identity (HachimanTeamID); refusing to connect", 78)
}
exit(exchange(xpc, payload: Data(payload.utf8)).code)

/// Thread-safe holder for the single XPC outcome.
final class Outcome: @unchecked Sendable {
    private let lock = NSLock()
    private var code: Int32?
    private var data: Data?
    /// First writer wins: a late error after a reply (or vice versa) is ignored.
    func set(_ c: Int32, reply: Data? = nil) -> Bool { lock.withLock { if code == nil { code = c; data = reply; return true }; return false } }
    var value: Int32? { lock.withLock { code } }
    var reply: Data? { lock.withLock { data } }
}

/// One request/reply over the pinned UI service. Nonisolated on purpose: XPC
/// calls these closures on its own queue, so they must not inherit the main
/// actor's isolation from top-level code (Swift 6 traps if they do).
nonisolated func exchange(_ xpc: XPCClientConfiguration, payload: Data, echo: Bool = true) -> (code: Int32, reply: Data?) {
    let conn = xpc.makeConnection()
    conn.resume()
    defer { conn.invalidate() }
    let done = DispatchSemaphore(value: 0)
    let outcome = Outcome()
    let errorHandler: @Sendable (any Error) -> Void = { error in
        // An unreachable daemon means status is unknown, never "protected" (REQ-EPT-022).
        if outcome.set(69) {
            FileHandle.standardError.write(Data("hachimanctl: daemon unavailable (\(error.localizedDescription)); protection status unknown\n".utf8))
        }
        done.signal()
    }
    let replyHandler: @Sendable (Data) -> Void = { reply in
        let text = String(decoding: reply, as: UTF8.self)
        if outcome.set(text.contains(#""ok":false"#) || text.hasPrefix(#"{"error""#) ? 1 : 0, reply: reply), echo {
            FileHandle.standardOutput.write(reply)
            FileHandle.standardOutput.write(Data("\n".utf8))
        }
        done.signal()
    }
    guard let proxy = conn.remoteObjectProxyWithErrorHandler(errorHandler) as? HachimanDaemonXPC else {
        FileHandle.standardError.write(Data("hachimanctl: cannot create daemon proxy; protection status unknown\n".utf8))
        return (69, nil)
    }
    proxy.request(payload, reply: replyHandler)
    if done.wait(timeout: .now() + 30) == .timedOut, outcome.set(69) {
        FileHandle.standardError.write(Data("hachimanctl: daemon did not respond; protection status unknown\n".utf8))
    }
    return (outcome.value ?? 69, outcome.reply)
}
