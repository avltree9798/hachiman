import Foundation
import Testing
import HachimanDomain
@testable import HachimanPosture

@Suite("iOS posture (MOB-002/003, REQ-EPT-039)")
struct PostureTests {
    let mapping = AdvisoryMapping(minimumSupported: "26.1.0", advisories: [
        Advisory(id: "HSA-2026-001", fixedIn: "26.1.0", severity: .high, confirmedApplicable: false),
        Advisory(id: "HSA-2026-002", fixedIn: "26.2.0", severity: .critical, confirmedApplicable: true),
    ])

    @Test func distinguishesOutdatedFromConfirmedApplicable() {
        #expect(mapping.status(osVersion: "26.2") == .current)
        #expect(mapping.status(osVersion: "26.1.1") == .confirmedApplicable(["HSA-2026-002"]))
        #expect(mapping.status(osVersion: "26.0") == .confirmedApplicable(["HSA-2026-002"]))
        let noConfirmed = AdvisoryMapping(minimumSupported: "26.1.0", advisories: [Advisory(id: "A", fixedIn: "26.1.0", severity: .high, confirmedApplicable: false)])
        #expect(noConfirmed.status(osVersion: "26.0.1") == .outdated)
        #expect(mapping.status(osVersion: "banana") == .unknown)
        #expect(mapping.status(osVersion: nil) == .unknown)
    }

    @Test func jailbreakNeedsMultipleIndependentSignalsAndUnknownStaysUnknown() {
        var s = JailbreakSignals()
        #expect(s.assessment == .insufficientEvidence)
        s.record(.suspiciousURLSchemeAvailable, true)
        #expect(s.assessment == .insufficientEvidence)  // one ambiguous signal never implies compromise
        s.record(.sandboxWritableOutsideContainer, nil)  // probe unavailable → unknown, not false
        #expect(s.unknownCount == 1)
        s.record(.knownJailbreakArtefactPresent, true)
        #expect(s.assessment == .multipleIndicators(2))
        #expect(s.assessment.isAttestation == false)
    }

    @Test(arguments: [("26.0", "26.0.0"), ("26.1.2", "26.1.2"), ("1", nil), ("26.x", nil), ("26.1.2.3", nil)])
    func versionParsing(_ s: String, _ normalised: String?) {
        #expect(OSVersion(s)?.description == normalised)
    }
}
