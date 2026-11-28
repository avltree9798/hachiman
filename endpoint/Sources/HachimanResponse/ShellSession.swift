import Darwin
import Foundation
import HachimanActions

/// How a live-shell session talks to the console (device credential + session ID).
public protocol ShellTransport: Sendable {
    /// Signed input envelopes after `after`, waiting briefly when there are none.
    func pollInput(after: Int64) async throws -> (envelopes: [Data], closed: Bool)
    /// Appends output; sequence numbers start at 1 and never skip.
    func postOutput(seq: Int64, data: Data, eof: Bool, exitCode: Int32?) async throws
}

public enum ShellOutcome: Sendable, Equatable {
    case exited(Int32)
    case closedByConsole
    case timedOut
    case idle
    case refused(String)
    case failed(String)

    public var reason: String {
        switch self {
        case .exited: "shell_exited"
        case .closedByConsole: "closed_by_admin"
        case .timedOut: "expired"
        case .idle: "idle"
        case .refused(let r): "refused_\(r)"
        case .failed(let r): "failed_\(r)"
        }
    }
}

/// The local opt-in: a root-owned regular file that nobody else can write.
/// Only `sudo hachimanctl shell allow` creates it; the console cannot.
public struct ShellOptIn: Sendable {
    public static let defaultPath = "/Library/Application Support/Hachiman/shell-allowed"
    let path: String
    let requiredOwner: uid_t

    public init(path: String = Self.defaultPath, requiredOwner: uid_t = 0) {
        self.path = path
        self.requiredOwner = requiredOwner
    }

    public var isAllowed: Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFREG && st.st_uid == requiredOwner && (st.st_mode & 0o022) == 0
    }
}

/// One live-shell session: a shell on a pseudo-terminal, fed only with verified,
/// in-order input, with output streamed in sequence. It ends on shell exit, a
/// console close, the time limit, idleness, or any input that fails verification.
public final class ShellSession: @unchecked Sendable {
    static let flushInterval: Duration = .milliseconds(50)
    static let maxChunk = 16 * 1024

    let verifier: ShellInputVerifier
    let transport: any ShellTransport
    let maxSeconds: Int
    let idleSeconds: Int
    let command: [String]

    private let lock = NSLock()
    private var buffer = Data()
    private var outcome: ShellOutcome?
    private var readerDone = false
    private var lastInput = Date()
    private var childExit: Int32?

    public init(verifier: ShellInputVerifier, transport: any ShellTransport, maxSeconds: Int, idleSeconds: Int = 600,
                command: [String] = ["/bin/zsh", "-il"]) {
        self.verifier = verifier
        self.transport = transport
        self.maxSeconds = max(1, min(maxSeconds, 1800))
        self.idleSeconds = idleSeconds
        self.command = command
    }

    func finish(_ o: ShellOutcome) { lock.withLock { if outcome == nil { outcome = o } } }
    var current: ShellOutcome? { lock.withLock { outcome } }

    public func run() async -> ShellOutcome {
        var master: Int32 = -1
        let pid: pid_t
        do { (master, pid) = try spawn() } catch {
            try? await transport.postOutput(seq: 1, data: Data("hachiman: could not start a shell\r\n".utf8), eof: true, exitCode: nil)
            return .failed("spawn")
        }
        let fd = master
        startReader(fd)
        startReaper(pid)

        let input = Task { await self.inputLoop(fd) }
        let deadline = Date().addingTimeInterval(TimeInterval(maxSeconds))
        var outSeq: Int64 = 0
        while current == nil {
            if !(await flush(&outSeq, eof: false, exitCode: nil)) { finish(.failed("console_unreachable")) }
            if Date() >= deadline { finish(.timedOut) }
            if lock.withLock({ Date().timeIntervalSince(lastInput) }) > TimeInterval(idleSeconds) { finish(.idle) }
            try? await Task.sleep(for: Self.flushInterval)
        }
        input.cancel()
        let result = current ?? .failed("internal")

        // Tear down the whole process group: HUP first, then KILL.
        if lock.withLock({ childExit }) == nil {
            kill(-pid, SIGHUP)
            for _ in 0..<20 where lock.withLock({ childExit }) == nil { try? await Task.sleep(for: .milliseconds(50)) }
            if lock.withLock({ childExit }) == nil { kill(-pid, SIGKILL) }
        }
        for _ in 0..<40 where !lock.withLock({ readerDone }) { try? await Task.sleep(for: .milliseconds(50)) }
        close(fd)
        let code: Int32? = if case .exited(let c) = result { c } else { nil }
        _ = await flush(&outSeq, eof: true, exitCode: code)
        return result
    }

    // MARK: Input

    func inputLoop(_ fd: Int32) async {
        var expected: Int64 = 1
        var failures = 0
        while !Task.isCancelled, current == nil {
            let batch: (envelopes: [Data], closed: Bool)
            do {
                batch = try await transport.pollInput(after: expected - 1)
                failures = 0
            } catch {
                failures += 1
                if failures > 30 { return finish(.failed("console_unreachable")) }
                try? await Task.sleep(for: .seconds(1))
                continue
            }
            for env in batch.envelopes {
                let input: ShellInput
                do { input = try verifier.verify(envelope: env, expectedSeq: expected) } catch let r as CommandRejection {
                    return finish(.refused(r.rawValue))  // never feed unverified or out-of-order input
                } catch { return finish(.refused("malformed")) }
                expected += 1
                lock.withLock { lastInput = Date() }
                switch input {
                case .data(let d):
                    guard writeAll(fd, d) else { return finish(.failed("pty_write")) }
                case .resize(let cols, let rows):
                    var ws = winsize(ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0)
                    _ = ioctl(fd, TIOCSWINSZ, &ws)
                }
            }
            if batch.closed { return finish(.closedByConsole) }
        }
    }

    func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { raw -> Bool in
            guard var p = raw.baseAddress else { return true }
            var left = raw.count
            while left > 0 {
                let n = write(fd, p, left)
                if n < 0 { if errno == EINTR || errno == EAGAIN { usleep(1000); continue }; return false }
                left -= n
                p += n
            }
            return true
        }
    }

    // MARK: Output

    func flush(_ seq: inout Int64, eof: Bool, exitCode: Int32?) async -> Bool {
        repeat {
            let chunk: Data = lock.withLock {
                let c = buffer.prefix(Self.maxChunk)
                buffer.removeFirst(c.count)
                return Data(c)
            }
            let last = lock.withLock { buffer.isEmpty }
            guard !chunk.isEmpty || (eof && last) else { return true }
            seq += 1
            var sent = false
            for attempt in 0..<3 {
                do {
                    try await transport.postOutput(seq: seq, data: chunk, eof: eof && last, exitCode: eof && last ? exitCode : nil)
                    sent = true
                    break
                } catch { try? await Task.sleep(for: .milliseconds(200 * (attempt + 1))) }
            }
            guard sent else { return false }
            if eof && last { return true }
        } while lock.withLock({ !buffer.isEmpty })
        return true
    }

    // MARK: Process

    func startReader(_ fd: Int32) {
        Thread.detachNewThread { [self] in
            var buf = [UInt8](repeating: 0, count: 8192)
            while true {
                let n = read(fd, &buf, buf.count)
                if n > 0 {
                    lock.withLock {
                        // Bounded: if the console can't keep up, drop the oldest output rather than grow without limit.
                        if buffer.count > 4 * 1024 * 1024 { buffer.removeFirst(buffer.count - 2 * 1024 * 1024) }
                        buffer.append(contentsOf: buf[0..<n])
                    }
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    break  // EOF / EIO: the terminal closed
                }
            }
            lock.withLock { readerDone = true }
        }
    }

    func startReaper(_ pid: pid_t) {
        Thread.detachNewThread { [self] in
            var status: Int32 = 0
            while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
            let code: Int32 = (status & 0x7f) == 0 ? (status >> 8) & 0xff : 128 + (status & 0x7f)
            lock.withLock { childExit = code }
            finish(.exited(code))
        }
    }

    func spawn() throws -> (Int32, pid_t) {
        var master: Int32 = -1, slave: Int32 = -1
        var ws = winsize(ws_row: 24, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0)
        guard openpty(&master, &slave, nil, nil, &ws) == 0 else { throw ResponseFailure.ioError }
        defer { close(slave) }
        var fa: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }
        for target: Int32 in [0, 1, 2] { posix_spawn_file_actions_adddup2(&fa, slave, target) }
        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        // New session (so the whole group can be signalled) and no inherited descriptors.
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT))

        let home = geteuid() == 0 ? "/var/root" : (getpwuid(geteuid()).map { String(cString: $0.pointee.pw_dir) } ?? "/")
        let env = ["TERM=xterm-256color", "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME=\(home)", "LANG=en_US.UTF-8",
                   "SHELL=\(command[0])", "HACHIMAN_LIVE_SHELL=1"]
        let argv = command.map { strdup($0) } + [nil]
        let envp = env.map { strdup($0) } + [nil]
        defer { (argv + envp).forEach { free($0) } }
        var pid: pid_t = 0
        guard posix_spawn(&pid, command[0], &fa, &attr, argv, envp) == 0 else {
            close(master)
            throw ResponseFailure.ioError
        }
        return (master, pid)
    }
}
