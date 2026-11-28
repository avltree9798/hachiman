import Darwin
import Foundation
import HachimanMobileThreat
import LocalAuthentication
import MachO
import NetworkExtension

/// Gathers device and network signals with public, non-invasive APIs only.
/// Every probe that can't run reports "unknown" rather than a guess.
enum Probes {
    static func deviceIntegrity() -> DeviceIntegrity.Signals {
        DeviceIntegrity.Signals(
            passcodeSet: passcodeSet(), jailbreakArtefacts: jailbreakArtefacts(),
            injectedLibraries: injectedLibraries(), debuggerAttached: debuggerAttached())
    }

    static func passcodeSet() -> Bool? {
        var error: NSError?
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) { return true }
        return (error as? LAError)?.code == .passcodeNotSet ? false : nil
    }

    /// A sandboxed app can't see these paths on a stock device.
    static func jailbreakArtefacts() -> [String] {
        DeviceIntegrity.artefactPaths.filter { FileManager.default.fileExists(atPath: $0) }
    }

    /// Libraries loaded into this process that belong to hooking frameworks.
    static func injectedLibraries() -> [String] {
        (0..<_dyld_image_count()).compactMap { i in
            guard let c = _dyld_get_image_name(i) else { return nil }
            let path = String(cString: c)
            return DeviceIntegrity.isInjectionLibrary(path: path) ? (path as NSString).lastPathComponent : nil
        }
    }

    static func debuggerAttached() -> Bool? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&mib, 4, &info, &size, nil, 0) == 0 else { return nil }
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }

    static func proxyConfigured() -> Bool? {
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else { return nil }
        let http = (settings["HTTPEnable"] as? Int) == 1, https = (settings["HTTPSEnable"] as? Int) == 1
        let pac = (settings["ProxyAutoConfigEnable"] as? Int) == 1
        return http || https || pac
    }

    /// Needs the Access Wi-Fi Information entitlement and location permission.
    static func wifiSecurity() async -> NetworkRisk.WiFi {
        guard let network = await NEHotspotNetwork.fetchCurrent() else { return .unknown }
        switch network.securityType {
        case .open: return .open
        case .personal, .enterprise, .WEP: return .secure
        default: return .unknown
        }
    }

    /// TLS interception: a HEAD request to well-known public hosts, inspecting the server trust.
    static func tlsChecks() async -> [String: TLSInterception.Verdict] {
        var out: [String: TLSInterception.Verdict] = [:]
        for host in TLSInterception.probeHosts { out[host] = await TrustProbe().run(host: host) }
        return out
    }
}

final class TrustProbe: NSObject, URLSessionDelegate, @unchecked Sendable {
    private var verdict: TLSInterception.Verdict = .unknown

    func run(host: String) async -> TLSInterception.Verdict {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 8
        cfg.urlCache = nil
        let session = URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var req = URLRequest(url: URL(string: "https://\(host)/")!)
        req.httpMethod = "HEAD"
        _ = try? await session.data(for: req)
        return verdict
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge) async
        -> (URLSession.AuthChallengeDisposition, URLCredential?)
    {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
            let trust = challenge.protectionSpace.serverTrust
        else { return (.performDefaultHandling, nil) }
        let trusted = SecTrustEvaluateWithError(trust, nil)
        let result = (SecTrustCopyResult(trust) as? [String: Any]) ?? [:]
        verdict = TLSInterception.verdict(trusted: trusted, trustResult: result)
        // Only observing: never accept a connection the system wouldn't.
        return (.performDefaultHandling, nil)
    }
}
