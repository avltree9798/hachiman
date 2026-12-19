#if os(macOS)
import EndpointSecurity
import Foundation
import HachimanDomain
import HachimanIPC

/// The files Mac info-stealers go after: browser password and cookie stores, keychains, crypto
/// wallets, SSH keys and messaging session data. Only opens of these paths reach the sensor, so the
/// volume stays low; rules CRED-010..013 decide which opens are suspicious.
public enum CredentialPaths {
    static let chromiumRoots = ["Google/Chrome", "BraveSoftware/Brave-Browser", "Microsoft Edge"]
    static let chromiumFiles = ["Login Data", "Login Data For Account", "Cookies", "Network/Cookies", "Web Data"]
    /// MetaMask, Phantom and Coinbase Wallet extension IDs.
    static let walletExtensions = ["nkbihfbeogaeaoehlefnkodbefgpgknn", "bfnaelmomeimhlpmgjnjophhpkkoljpa", "hnfanknocfeofbddgcijnmhnfnkdnaad"]
    static let firefoxFiles = ["logins.json", "key4.db", "cookies.sqlite"]

    /// Path prefixes to watch for one home folder. `list` returns a directory's entry names
    /// (empty if it doesn't exist), so browser profiles are watched as they exist.
    public static func targets(home: String, list: (String) -> [String]) -> [String] {
        let support = "\(home)/Library/Application Support"
        var out: [String] = []
        for root in chromiumRoots.map({ "\(support)/\($0)" }) {
            for profile in list(root).sorted() where profile == "Default" || profile == "Guest Profile" || profile.hasPrefix("Profile ") {
                let dir = "\(root)/\(profile)"
                out += chromiumFiles.map { "\(dir)/\($0)" }
                out += walletExtensions.map { "\(dir)/Local Extension Settings/\($0)" }
            }
        }
        let firefox = "\(support)/Firefox/Profiles"
        for profile in list(firefox).sorted() where !profile.hasPrefix(".") {
            out += firefoxFiles.map { "\(firefox)/\(profile)/\($0)" }
        }
        out += [
            "\(home)/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
            "\(home)/Library/Cookies/Cookies.binarycookies",
            "\(home)/Library/Keychains/",
            "\(support)/Exodus/exodus.wallet", "\(home)/.electrum/wallets", "\(support)/atomic/Local Storage",
            "\(support)/Ledger Live", "\(support)/Bitcoin/wallets",
            "\(home)/.ssh/id_", "\(support)/Telegram Desktop/tdata", "\(support)/discord/Local Storage",
        ]
        return out
    }

    /// Every user's home folder under /Users (not Shared or hidden folders).
    public static func homes(list: (String) -> [String] = listDirectory) -> [String] {
        list("/Users").filter { !$0.hasPrefix(".") && $0 != "Shared" && $0 != "Guest" }.sorted().map { "/Users/\($0)" }
    }

    public static func all(list: (String) -> [String] = listDirectory) -> [String] {
        homes(list: list).flatMap { targets(home: $0, list: list) }
    }

    public static func listDirectory(_ path: String) -> [String] {
        (try? FileManager.default.contentsOfDirectory(atPath: path)) ?? []
    }

    /// Apple system processes that open these files all day (Spotlight, keychain and backup
    /// services, WebKit). SIP protects these paths, so muting them can't hide a stealer, and the
    /// rules would ignore them anyway; muting only saves work.
    public static let quietProcesses = [
        "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/",
        "/System/Library/Frameworks/WebKit.framework/",
        "/System/Library/CoreServices/backupd.bundle/",
        "/usr/libexec/securityd", "/usr/libexec/secd", "/usr/libexec/trustd",
    ]
}

/// A second, notification-only ES client for credential-file opens. It is separate from the main
/// client because inverting target-path muting applies to a whole client: on the main client it
/// would silence every other file event.
public final class CredentialAccessClient: @unchecked Sendable {
    public static let subscriptionName = "NOTIFY_OPEN_CREDENTIALS"
    private var client: OpaquePointer?
    private let lock = NSLock()
    private var tracker = KernelSequenceTracker()
    private var watched: Set<String> = []
    private let onEvent: @Sendable (JSONValue) -> Void
    private let onDrops: @Sendable (KernelSequenceTracker.Drops) -> Void
    public private(set) var activeSubscriptions: Set<String> = []

    public init(onEvent: @escaping @Sendable (JSONValue) -> Void, onDrops: @escaping @Sendable (KernelSequenceTracker.Drops) -> Void) {
        self.onEvent = onEvent
        self.onDrops = onDrops
    }

    /// Starts watching `targets`. Returns false (and leaves nothing running) if any step fails,
    /// because a half-configured client could deliver every open on the Mac.
    @discardableResult
    public func start(targets: [String]) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard client == nil else { return true }
        var c: OpaquePointer?
        guard es_new_client(&c, { [weak self] _, msg in self?.handle(msg) }) == ES_NEW_CLIENT_RESULT_SUCCESS, let c else { return false }
        // Order matters: invert and mute before subscribing, so no unfiltered open is ever delivered.
        var ok = es_invert_muting(c, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS
        for t in targets where ok { ok = es_mute_path(c, t, ES_MUTE_PATH_TYPE_TARGET_PREFIX) == ES_RETURN_SUCCESS }
        for p in CredentialPaths.quietProcesses where ok { _ = es_mute_path(c, p, ES_MUTE_PATH_TYPE_PREFIX) }
        var open = ES_EVENT_TYPE_NOTIFY_OPEN
        if ok { ok = es_subscribe(c, &open, 1) == ES_RETURN_SUCCESS }
        guard ok else {
            es_delete_client(c)
            return false
        }
        client = c
        watched = Set(targets)
        tracker.resetForNewClient()
        activeSubscriptions = [Self.subscriptionName]
        return true
    }

    /// Adds paths that appeared since start (a new browser profile or user). Muting is additive.
    public func watch(_ targets: [String]) {
        lock.lock()
        defer { lock.unlock() }
        guard let c = client else { return }
        for t in targets where !watched.contains(t) {
            if es_mute_path(c, t, ES_MUTE_PATH_TYPE_TARGET_PREFIX) == ES_RETURN_SUCCESS { watched.insert(t) }
        }
    }

    public func stop() {
        lock.lock()
        defer { lock.unlock() }
        if let c = client {
            _ = es_unsubscribe_all(c)
            _ = es_delete_client(c)
        }
        client = nil
        watched = []
        activeSubscriptions = []
    }

    private func handle(_ msg: UnsafePointer<es_message_t>) {
        let m = msg.pointee
        if m.version >= 4 {
            let drops = lock.withLock { tracker.observe(eventType: m.event_type.rawValue, seq: m.seq_num, globalSeq: m.global_seq_num) }
            if drops.typeDropped > 0 || drops.globalDropped > 0 { onDrops(drops) }
        }
        guard let (event, _) = ESProjection.project(msg) else { return }
        onEvent(event)
    }
}
#endif
