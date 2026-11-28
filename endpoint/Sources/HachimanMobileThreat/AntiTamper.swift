import Foundation
import HachimanLowLevel
import MachO

/// What the anti-tamper probes saw. Every list compares a hookable view (libc,
/// the dyld API) with one that bypasses it (direct system calls, the raw dyld
/// image table); a disagreement means something is actively hiding.
public struct TamperEvidence: Sendable, Equatable {
    public var hiddenPaths: [String] = []          // exist via direct syscall, "absent" via libc
    public var hiddenImages: [String] = []         // in dyld's raw table, missing from the dyld API
    public var injectedImages: [String] = []       // known tweak-injection frameworks loaded
    public var hookedFunctions: [String] = []      // libsystem_kernel wrappers whose code was patched
    public var interposedFunctions: [String] = []  // symbols resolving outside libsystem_kernel
    public var sandboxWritable = false             // could create a file outside the app sandbox
    public var codeSignatureValid: Bool?           // CS_VALID from csops (nil: couldn't read)
    public var insertLibrariesEnv = false          // DYLD_INSERT_LIBRARIES present in our environment

    public init(hiddenPaths: [String] = [], hiddenImages: [String] = [], injectedImages: [String] = [], hookedFunctions: [String] = [],
                interposedFunctions: [String] = [], sandboxWritable: Bool = false, codeSignatureValid: Bool? = nil, insertLibrariesEnv: Bool = false) {
        self.hiddenPaths = hiddenPaths
        self.hiddenImages = hiddenImages
        self.injectedImages = injectedImages
        self.hookedFunctions = hookedFunctions
        self.interposedFunctions = interposedFunctions
        self.sandboxWritable = sandboxWritable
        self.codeSignatureValid = codeSignatureValid
        self.insertLibrariesEnv = insertLibrariesEnv
    }
}

public enum AntiTamper {
    /// Name fragments of tweak-injection / hooking / hiding frameworks (matched case-insensitively).
    static let injectionMarkers = [
        "substrate", "substitute", "ellekit", "libhooker", "tweakinject", "shadow.dylib", "kernbypass", "fishhook",
        "frida", "cycript", "a-bypass", "flyjb", "liberty", "hidejb", "choicy", "crane", "/var/jb/", "procursus",
    ]

    public static func injectionImages(_ images: [String]) -> [String] {
        images.filter { img in let l = img.lowercased(); return injectionMarkers.contains { l.contains($0) } }
    }

    static func sample(_ items: [String]) -> String {
        let shown = items.prefix(3).map { ($0 as NSString).lastPathComponent }.joined(separator: ", ")
        return items.count > 3 ? "\(shown) and \(items.count - 3) more" : shown
    }

    public static func assess(_ e: TamperEvidence) -> [Finding] {
        var out: [Finding] = []
        if !e.hiddenPaths.isEmpty || !e.hiddenImages.isEmpty {
            out.append(Finding(
                id: "device.hiding_detected", category: .device, severity: .critical, title: "Jailbreak hiding tool detected",
                detail: "Something on this iPhone is actively hiding a jailbreak from apps (hidden: \(sample(e.hiddenPaths + e.hiddenImages))). Hiding tools are used to defeat security checks.",
                remediation: "Treat this device as compromised: remove it from work use, back up your data, and restore iOS from a computer (Finder) to remove the jailbreak."))
        }
        if !e.injectedImages.isEmpty || e.insertLibrariesEnv {
            out.append(Finding(
                id: "device.tweak_injection", category: .device, severity: .high, title: "Code is being injected into apps",
                detail: "A tweak-injection framework is loaded into this app\(e.injectedImages.isEmpty ? "" : " (\(sample(e.injectedImages)))"). Injected code can read and change what apps do.",
                remediation: "Remove the jailbreak by restoring iOS from a computer, then reinstall Hachiman."))
        }
        if !e.hookedFunctions.isEmpty || !e.interposedFunctions.isEmpty {
            out.append(Finding(
                id: "device.system_hooks", category: .device, severity: .high, title: "System functions have been hooked",
                detail: "Core system functions (\(sample(e.hookedFunctions + e.interposedFunctions))) have been patched or redirected in this app. This is how jailbreak and hiding tweaks intercept apps.",
                remediation: "Restore iOS from a computer to remove the modification."))
        }
        if e.sandboxWritable {
            out.append(Finding(
                id: "device.sandbox_broken", category: .device, severity: .critical, title: "App sandbox is broken",
                detail: "This app could write outside its sandbox, which a stock iPhone never allows. The device's core security boundary has been removed.",
                remediation: "Treat this device as compromised and restore iOS from a computer."))
        }
        if e.codeSignatureValid == false {
            out.append(Finding(
                id: "device.code_signature_invalid", category: .device, severity: .high, title: "App code signature isn't valid",
                detail: "iOS reports that this app's running code no longer matches its signature, which happens when it has been modified.",
                remediation: "Delete Hachiman and reinstall it, then restore iOS if this persists."))
        }
        return out
    }
}

/// Collects TamperEvidence using direct system calls and the raw dyld image table.
public enum TamperProbe {
    /// Bare libsystem_kernel syscall stubs (first instruction `mov x16, #n`; verified on
    /// stock arm64 Darwin). Hiding tweaks hook these to make files disappear.
    public static let wrappersChecked = ["access", "stat", "lstat", "fstat", "readlink", "readlinkat", "faccessat", "fstatat",
                                         "__open", "__openat", "getattrlist", "statfs", "csops"]
    /// Ordinary (non-stub) functions: only checked for where they resolve.
    static let originChecked = ["open", "openat"]

    public static func rawImagePaths(max: Int = 2048) -> [String] {
        let len = 1024
        var buf = [CChar](repeating: 0, count: max * len)
        let n = Int(hm_raw_image_paths(&buf, max, len))
        guard n > 0 else { return [] }
        return (0..<Swift.min(n, max)).map { i in
            buf.withUnsafeBufferPointer { String(cString: $0.baseAddress! + i * len) }
        }.filter { !$0.isEmpty }
    }

    /// `/var` is a symlink to `/private/var`: the raw table and the dyld API may spell
    /// the same file either way, so compare a canonical form.
    static func canonical(_ p: String) -> String { p.hasPrefix("/private/") ? String(p.dropFirst("/private".count)) : p }

    /// Images in the raw dyld table that the dyld API doesn't report. Our own bundle and
    /// dyld itself are never counted: hiding tools hide their own libraries, not ours.
    public static func hiddenImages(raw: [String], api: Set<String>, ownBundle: String?) -> [String] {
        let apiCanon = Set(api.map(canonical))
        let own = ownBundle.map { canonical($0).hasSuffix("/") ? canonical($0) : canonical($0) + "/" }
        return raw.filter { p in
            let c = canonical(p)
            if c == "/usr/lib/dyld" { return false }
            if let own, c.hasPrefix(own) { return false }
            return !apiCanon.contains(c)
        }
    }

    static func dyldAPIImagePaths() -> Set<String> {
        Set((0..<_dyld_image_count()).compactMap { _dyld_get_image_name($0).map { String(cString: $0) } })
    }

    public static func collect(paths: [String], sandboxProbePath: String?) -> TamperEvidence {
        var e = TamperEvidence()
        for p in paths where hm_raw_access(p) == 0 && access(p, F_OK) != 0 { e.hiddenPaths.append(p) }
        let raw = rawImagePaths()
        let api = dyldAPIImagePaths()
        if !api.isEmpty { e.hiddenImages = hiddenImages(raw: raw, api: api, ownBundle: Bundle.main.bundlePath) }
        e.injectedImages = AntiTamper.injectionImages(raw)
        for f in wrappersChecked where hm_syscall_wrapper_intact(f) == 0 { e.hookedFunctions.append(f) }
        for f in wrappersChecked + originChecked where hm_symbol_in_image(f, "libsystem_kernel.dylib") == 0 { e.interposedFunctions.append(f) }
        if let p = sandboxProbePath { e.sandboxWritable = hm_raw_create_probe(p) == 0 }
        var flags: UInt32 = 0
        if hm_raw_csops_status(getpid(), &flags) == 0 { e.codeSignatureValid = (flags & 0x1) != 0 }  // CS_VALID
        e.insertLibrariesEnv = ProcessInfo.processInfo.environment["DYLD_INSERT_LIBRARIES"] != nil
        return e
    }
}
