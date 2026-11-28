import Foundation
import Testing
@testable import HachimanMobileThreat

@Suite("Anti-tamper probes on a clean system (this Mac)")
struct TamperProbeTests {
    @Test func rawSyscallsAgreeWithLibcWhenNothingIsHidden() {
        let paths = ["/bin/sh", "/usr/lib/libSystem.B.dylib", "/definitely/not/here-\(UUID().uuidString)"]
        let e = TamperProbe.collect(paths: paths, sandboxProbePath: nil)
        #expect(e.hiddenPaths.isEmpty)
        #expect(e.hiddenImages.isEmpty)
    }

    @Test func libsystemKernelWrappersAreNotHooked() {
        let e = TamperProbe.collect(paths: [], sandboxProbePath: nil)
        #expect(e.hookedFunctions.isEmpty, "\(e.hookedFunctions)")
        #expect(e.interposedFunctions.isEmpty, "\(e.interposedFunctions)")
        #expect(TamperProbe.wrappersChecked.count >= 5)
    }

    @Test func rawImageListSeesTheLoadedImages() {
        let images = TamperProbe.rawImagePaths()
        #expect(images.count > 10)
        #expect(images.contains { $0.hasSuffix("libsystem_kernel.dylib") })
    }

    @Test func sandboxProbeDetectsWritableLocations() {
        // Unsandboxed test process: a temp path is writable (on a stock iPhone the probe targets are not).
        let p = NSTemporaryDirectory() + "hm-probe-\(UUID().uuidString)"
        #expect(TamperProbe.collect(paths: [], sandboxProbePath: p).sandboxWritable)
        #expect(!FileManager.default.fileExists(atPath: p))  // cleaned up
        #expect(!TamperProbe.collect(paths: [], sandboxProbePath: "/System/hm-\(UUID().uuidString)").sandboxWritable)
    }

    @Test func codeSignatureStatusIsReadDirectly() {
        #expect(TamperProbe.collect(paths: [], sandboxProbePath: nil).codeSignatureValid != nil)
    }
}

@Suite("Anti-tamper verdicts")
struct AntiTamperVerdictTests {
    func ids(_ e: TamperEvidence) -> Set<String> { Set(AntiTamper.assess(e).map(\.id)) }

    @Test func cleanEvidenceHasNoFindings() {
        #expect(AntiTamper.assess(TamperEvidence()).isEmpty)
    }

    @Test func hidingIsWorseThanAPlainJailbreak() {
        let f = AntiTamper.assess(TamperEvidence(hiddenPaths: ["/var/jb"]))
        #expect(f.map(\.id) == ["device.hiding_detected"] && f[0].severity == .critical)
        #expect(ids(TamperEvidence(hiddenImages: ["/usr/lib/TweakInject/Shadow.dylib"])) == ["device.hiding_detected"])
    }

    @Test func eachTamperPatternHasItsOwnFinding() {
        #expect(ids(TamperEvidence(hookedFunctions: ["access"])) == ["device.system_hooks"])
        #expect(ids(TamperEvidence(interposedFunctions: ["stat"])) == ["device.system_hooks"])
        #expect(ids(TamperEvidence(sandboxWritable: true)) == ["device.sandbox_broken"])
        #expect(ids(TamperEvidence(codeSignatureValid: false)) == ["device.code_signature_invalid"])
        #expect(ids(TamperEvidence(injectedImages: ["/usr/lib/libellekit.dylib"])) == ["device.tweak_injection"])
        #expect(ids(TamperEvidence(insertLibrariesEnv: true)) == ["device.tweak_injection"])
    }

    @Test func knownInjectionFrameworksAreRecognisedByName() {
        let raw = ["/usr/lib/libSystem.B.dylib", "/var/jb/usr/lib/TweakInject/Shadow.dylib", "/usr/lib/libsubstrate.dylib",
                   "/private/preboot/ABC/jb-x/procursus/usr/lib/libellekit.dylib", "/Library/MobileSubstrate/DynamicLibraries/KernBypass.dylib"]
        #expect(Set(AntiTamper.injectionImages(raw)) == Set(raw.dropFirst()))
    }

    @Test func detailsNeverLeakFullPathsBeyondABoundedList() {
        let many = (0..<50).map { "/var/jb/x\($0)" }
        let f = AntiTamper.assess(TamperEvidence(hiddenPaths: many))
        #expect(f[0].detail.count < 400)
    }
}

import HachimanLowLevel

@Suite("Anti-tamper detectors fire on altered code")
struct TamperDetectorPositiveTests {
    @Test func prologueCheckFlagsANonStubEntry() {
        // `open` legitimately isn't a bare stub; a hooked stub looks like this (no `mov x16`).
        #expect(hm_syscall_wrapper_intact("open") == 0)
        #expect(hm_syscall_wrapper_intact("access") == 1)
        #expect(hm_syscall_wrapper_intact("no_such_symbol_hachiman") == -1)
    }

    @Test func originCheckFlagsSymbolsFromOtherImages() {
        // `strlen` lives in libsystem_platform: resolving outside libsystem_kernel is what an interposer looks like.
        #expect(hm_symbol_in_image("strlen", "libsystem_kernel.dylib") == 0)
        #expect(hm_symbol_in_image("access", "libsystem_kernel.dylib") == 1)
    }

    @Test func rawAccessSeesWhatLibcSees() {
        #expect(hm_raw_access("/bin/sh") == 0)
        #expect(hm_raw_access("/nope-\(UUID().uuidString)") == -ENOENT)
    }
}

@Suite("Hidden-image comparison (regression: own app reported as hidden on iOS)")
struct HiddenImageComparisonTests {
    let main = "/private/var/containers/Bundle/Application/ABC/HachimanMobileApp.app/HachimanMobileApp"

    @Test func sameFileSpelledDifferentlyIsNotHidden() {
        let raw = [main, "/usr/lib/libSystem.B.dylib", "/private/var/containers/Bundle/Application/ABC/HachimanMobileApp.app/Frameworks/x.dylib"]
        let api: Set<String> = ["/var/containers/Bundle/Application/ABC/HachimanMobileApp.app/HachimanMobileApp", "/usr/lib/libSystem.B.dylib",
                                "/var/containers/Bundle/Application/ABC/HachimanMobileApp.app/Frameworks/x.dylib"]
        #expect(TamperProbe.hiddenImages(raw: raw, api: api, ownBundle: "/var/containers/Bundle/Application/ABC/HachimanMobileApp.app").isEmpty)
    }

    @Test func ourOwnBundleAndDyldAreNeverReported() {
        let raw = [main, "/usr/lib/dyld"]
        #expect(TamperProbe.hiddenImages(raw: raw, api: [], ownBundle: "/private/var/containers/Bundle/Application/ABC/HachimanMobileApp.app").isEmpty)
    }

    @Test func aGenuinelyHiddenTweakIsStillCaught() {
        let raw = [main, "/var/jb/usr/lib/TweakInject/Shadow.dylib", "/usr/lib/libSystem.B.dylib"]
        let api: Set<String> = [main, "/usr/lib/libSystem.B.dylib"]
        #expect(TamperProbe.hiddenImages(raw: raw, api: api, ownBundle: "/private/var/containers/Bundle/Application/ABC/HachimanMobileApp.app")
                == ["/var/jb/usr/lib/TweakInject/Shadow.dylib"])
    }
}
