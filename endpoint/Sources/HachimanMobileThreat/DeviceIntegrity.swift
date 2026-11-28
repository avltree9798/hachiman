import Foundation
import HachimanDomain

/// Device integrity from non-invasive, public-API signals (REQ-EPT-039). A
/// single ambiguous indicator is reported as an anomaly, never as compromise.
public enum DeviceIntegrity {
    public struct Signals: Sendable, Equatable {
        public var passcodeSet: Bool?
        /// Jailbreak filesystem artefacts that a sandboxed app should never see.
        public var jailbreakArtefacts: [String]
        /// Code-injection / instrumentation libraries loaded into this process.
        public var injectedLibraries: [String]
        public var debuggerAttached: Bool?

        public init(passcodeSet: Bool? = nil, jailbreakArtefacts: [String] = [], injectedLibraries: [String] = [], debuggerAttached: Bool? = nil) {
            self.passcodeSet = passcodeSet
            self.jailbreakArtefacts = jailbreakArtefacts
            self.injectedLibraries = injectedLibraries
            self.debuggerAttached = debuggerAttached
        }

        public var unknownCount: Int { [passcodeSet, debuggerAttached].filter { $0 == nil }.count }
    }

    /// Names of well-known hooking / instrumentation frameworks.
    static let injectionMarkers = ["mobilesubstrate", "substrateloader", "libsubstrate", "substitute", "libhooker", "ellekit",
                                   "frida", "cynject", "tweakinject", "libcycript", "sslkillswitch", "shadow.dylib"]

    public static func isInjectionLibrary(path: String) -> Bool {
        let name = (path as NSString).lastPathComponent.lowercased()
        return injectionMarkers.contains { name.contains($0) }
    }

    /// Paths only present on jailbroken devices (rootful and rootless).
    public static let artefactPaths = [
        "/var/jb", "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app", "/private/var/lib/apt",
        "/usr/libexec/cydia", "/etc/apt", "/private/preboot/jb", "/usr/sbin/sshd", "/usr/bin/ssh",
        // Rootless jailbreaks (Dopamine, palera1n): everything lives under /var/jb -> /private/preboot/<hash>/jb-*.
        "/var/jb/usr/lib/TweakInject", "/var/jb/Library/MobileSubstrate", "/var/jb/usr/bin/bash", "/var/jb/.installed_dopamine",
        "/var/jb/.procursus_strapped", "/var/jb/Applications/Sileo.app", "/var/jb/usr/lib/libellekit.dylib",
        "/Library/MobileSubstrate/MobileSubstrate.dylib", "/usr/lib/TweakInject", "/.bootstrapped", "/.installed_palera1n",
    ]

    public static func assess(_ s: Signals) -> [Finding] {
        var out: [Finding] = []
        if s.passcodeSet == false {
            out.append(Finding(
                id: "device.no_passcode", category: .device, severity: .high, title: "No passcode set",
                detail: "Without a passcode the device's data isn't encrypted at rest, and anyone holding it can unlock it.",
                remediation: "Settings › Face ID & Passcode › Turn Passcode On. Use a 6-digit or alphanumeric code."))
        }
        let independent = (s.jailbreakArtefacts.isEmpty ? 0 : 1) + (s.injectedLibraries.isEmpty ? 0 : 1)
        let evidence = (s.jailbreakArtefacts + s.injectedLibraries).prefix(6).joined(separator: ", ")
        if independent >= 2 {
            out.append(Finding(
                id: "device.jailbreak_likely", category: .device, severity: .critical, title: "Device integrity compromised",
                detail: "Independent indicators of a jailbreak or code injection were found: \(evidence). iOS security protections can't be relied on.",
                remediation: "Restore the device with the latest iOS (Settings › General › Transfer or Reset iPhone), then reinstall apps from the App Store."))
        } else if !s.injectedLibraries.isEmpty {
            out.append(Finding(
                id: "device.instrumentation", category: .device, severity: .high, title: "Code injection detected",
                detail: "Instrumentation libraries are loaded into this app: \(evidence).",
                remediation: "Remove any tweak or instrumentation tools, and restore the device if you didn't install them yourself."))
        } else if !s.jailbreakArtefacts.isEmpty {
            out.append(Finding(
                id: "device.integrity_anomaly", category: .device, severity: .medium, title: "Possible jailbreak artefact",
                detail: "One jailbreak indicator was found (\(evidence)). One signal alone isn't proof of a jailbreak.",
                remediation: "If you didn't jailbreak this device, restore it with the latest iOS."))
        }
        if s.debuggerAttached == true {
            out.append(Finding(
                id: "device.debugger_attached", category: .device, severity: .high, title: "Debugger attached to Hachiman",
                detail: "Another process is tracing this app, which can be used to tamper with security checks.",
                remediation: "Close any development or instrumentation tools and restart Hachiman."))
        }
        return out
    }
}
