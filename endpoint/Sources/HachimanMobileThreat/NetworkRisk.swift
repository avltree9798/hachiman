import Foundation
import HachimanDomain

/// TLS interception detection. Public CAs must meet Apple's certificate
/// transparency policy, so a trusted chain without CT compliance on a public
/// website means a non-public root: a user-installed CA or a MitM proxy.
public enum TLSInterception {
    public enum Verdict: String, Sendable, Equatable { case clean, interceptionSuspected = "interception_suspected", untrusted, unknown }
    /// Value of `kSecTrustCertificateTransparency` in `SecTrustCopyResult`.
    public static let ctKey = "TrustCertificateTransparency"

    public static func verdict(trusted: Bool, trustResult: [String: Any]) -> Verdict {
        guard trusted else { return .untrusted }
        return (trustResult[ctKey] as? Bool) == true ? .clean : .interceptionSuspected
    }

    /// Well-known public hosts probed with a HEAD request (no data sent beyond the TLS handshake).
    public static let probeHosts = ["www.apple.com", "www.cloudflare.com"]
}

public enum NetworkRisk {
    public enum WiFi: String, Sendable, Equatable { case secure, open, notConnected = "not_connected", unknown }

    public struct Signals: Sendable, Equatable {
        public var tls: [String: TLSInterception.Verdict]
        public var proxyConfigured: Bool?
        public var wifi: WiFi
        public init(tls: [String: TLSInterception.Verdict] = [:], proxyConfigured: Bool? = nil, wifi: WiFi = .unknown) {
            self.tls = tls
            self.proxyConfigured = proxyConfigured
            self.wifi = wifi
        }
    }

    public static func assess(_ s: Signals) -> [Finding] {
        var out: [Finding] = []
        let intercepted = s.tls.filter { $0.value == .interceptionSuspected }.keys.sorted()
        if !intercepted.isEmpty {
            out.append(Finding(
                id: "network.tls_interception", category: .network, severity: .critical, title: "Encrypted traffic is being intercepted",
                detail: "Connections to \(intercepted.joined(separator: ", ")) were decrypted by a certificate that isn't publicly trusted. Someone on this network, or a profile on this device, can read your traffic.",
                remediation: "Disconnect from this network. Check Settings › General › About › Certificate Trust Settings and VPN & Device Management for profiles you don't recognise, and remove them."))
        }
        if s.proxyConfigured == true {
            out.append(Finding(
                id: "network.proxy", category: .network, severity: .medium, title: "Web proxy configured",
                detail: "Traffic on this network goes through an HTTP proxy, which can observe or alter unencrypted requests.",
                remediation: "If this isn't your organisation's proxy, open Settings › Wi-Fi › (i) › Configure Proxy and set it to Off."))
        }
        if s.wifi == .open {
            out.append(Finding(
                id: "network.open_wifi", category: .network, severity: .medium, title: "Connected to an open Wi-Fi network",
                detail: "This network has no encryption. Other people nearby can see which sites you visit.",
                remediation: "Use mobile data or a password-protected network for anything sensitive."))
        }
        return out
    }
}
