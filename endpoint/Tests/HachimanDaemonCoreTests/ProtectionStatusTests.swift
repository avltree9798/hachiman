import Testing
import HachimanDomain
@testable import HachimanDaemonCore

private let t0: Int64 = 1_795_773_600_000_000  // 2026-11-27T10:00:00Z
private func s(_ seconds: Int64) -> Int64 { t0 + seconds * 1_000_000 }

private func healthy(at now: Int64) -> SensorHealthSnapshot {
    SensorHealthSnapshot(
        extensionState: .activatedEnabled,
        clientResult: .success,
        fdaEvidence: .granted(verifiedAtMicros: now),
        mandatorySubscriptions: SensorHealthSnapshot.requiredSubscriptions,
        activeSubscriptions: SensorHealthSnapshot.requiredSubscriptions,
        sessionAlive: true,
        ipcConnected: true,
        lastHeartbeatMicros: now,
        eventLossRatio: 0,
        hashCoverageRatio: 1
    )
}

@Suite("Protection status (SEC-FDA-001)")
struct ProtectionStatusTests {
    let policy = ProtectionPolicy()

    @Test func healthyIsProtectedDetectionOnly() {
        let st = policy.evaluate(healthy(at: t0), nowMicros: t0)
        #expect(st.status == .protected)
        #expect(st.scope == "detection_only")
    }

    @Test(arguments: [
        (SensorHealthSnapshot.ExtensionState.notInstalled, ReasonCode.extensionNotInstalled),
        (.awaitingUserApproval, .extensionAwaitingApproval),
        (.denied, .extensionDenied),
        (.uninstalling, .extensionNotInstalled),
    ])
    func setupIncompleteIsUnprotected(_ state: SensorHealthSnapshot.ExtensionState, _ reason: ReasonCode) {
        var h = healthy(at: t0)
        h.extensionState = state
        let st = policy.evaluate(h, nowMicros: t0)
        #expect(st.status == .unprotected)
        #expect(st.reasons.contains(reason))
    }

    @Test(arguments: [
        (ESClientResult.errNotEntitled, ReasonCode.esNotEntitled),
        (.errNotPermitted, .fdaMissing),
        (.errNotPrivileged, .esNotPrivileged),
        (.errTooManyClients, .esClientFailed),
        (.errInternal, .esClientFailed),
        (.notAttempted, .sensorStopped),
    ])
    func clientFailuresAreDistinguished(_ result: ESClientResult, _ reason: ReasonCode) {
        var h = healthy(at: t0)
        h.clientResult = result
        let st = policy.evaluate(h, nowMicros: t0)
        #expect(st.status == .unprotected && st.reasons.contains(reason))
    }

    @Test func fdaEvidenceExpiresAfter300Seconds() {
        var h = healthy(at: t0)
        h.lastHeartbeatMicros = s(300)  // sensor alive and fresh; only FDA evidence ages
        #expect(policy.evaluate(h, nowMicros: s(300)).status == .protected)
        h.lastHeartbeatMicros = s(301)
        let st = policy.evaluate(h, nowMicros: s(301))
        #expect(st.status == .unprotected && st.reasons.contains(.fdaVerificationStale))
    }

    @Test func liveSessionDoesNotRefreshFDAEvidence() {
        var h = healthy(at: t0)
        h.lastHeartbeatMicros = s(400)
        h.sessionAlive = true
        #expect(policy.evaluate(h, nowMicros: s(400)).status == .unprotected)
    }

    @Test(arguments: [FDAEvidence.unknown, .denied(observedAtMicros: t0), .revoked(observedAtMicros: t0)])
    func missingOrRevokedFDANeverProtected(_ fda: FDAEvidence) {
        var h = healthy(at: t0)
        h.fdaEvidence = fda
        #expect(policy.evaluate(h, nowMicros: t0).status == .unprotected)
    }

    @Test func futureDatedEvidenceIsNotTrusted() {
        var h = healthy(at: t0)
        h.fdaEvidence = .granted(verifiedAtMicros: s(120))
        #expect(policy.evaluate(h, nowMicros: t0).status == .unprotected)
    }

    @Test func missingMandatorySubscriptionIsUnprotected() {
        var h = healthy(at: t0)
        h.activeSubscriptions.remove("NOTIFY_TCC_MODIFY")
        let st = policy.evaluate(h, nowMicros: t0)
        #expect(st.status == .unprotected && st.reasons.contains(.mandatorySubscriptionMissing))
    }

    @Test func staleSensorHeartbeatIsUnknownNotHealthy() {
        var h = healthy(at: t0)
        h.lastHeartbeatMicros = s(-61)
        let st = policy.evaluate(h, nowMicros: t0)
        #expect(st.status == .unprotected && st.reasons.contains(.sensorHealthStale))
        var noIPC = healthy(at: t0)
        noIPC.ipcConnected = false
        #expect(policy.evaluate(noIPC, nowMicros: t0).reasons.contains(.ipcDisconnected))
    }

    @Test func elevatedLossOrLowHashCoverageIsDegraded() {
        var h = healthy(at: t0)
        h.eventLossRatio = 0.02
        #expect(policy.evaluate(h, nowMicros: t0).status == .degraded)
        var h2 = healthy(at: t0)
        h2.hashCoverageRatio = 0.5
        let st = policy.evaluate(h2, nowMicros: t0)
        #expect(st.status == .degraded && st.reasons.contains(.hashCoverageLow))
    }

    @Test func noSnapshotAtAllIsUnprotected() {
        #expect(policy.evaluate(nil, nowMicros: t0).status == .unprotected)
    }
}

@Suite("HEALTH-001 episodes")
struct HealthEpisodeTests {
    @Test func criticalEventOncePerEpisodeAndRecoveryRequiresRevalidation() {
        var tracker = HealthEpisodeTracker()
        let policy = ProtectionPolicy()
        var h = healthy(at: t0)
        #expect(tracker.observe(policy.evaluate(h, nowMicros: t0), nowMicros: t0).isEmpty)

        h.fdaEvidence = .revoked(observedAtMicros: s(10))
        let e1 = tracker.observe(policy.evaluate(h, nowMicros: s(10)), nowMicros: s(10))
        #expect(e1.count == 1 && e1[0].ruleID == "HEALTH-001" && e1[0].severity == .critical && e1[0].kind == .episodeStarted)
        #expect(e1[0].isOperational)  // never labelled a malware detection
        // Same episode: no duplicate critical event.
        #expect(tracker.observe(policy.evaluate(h, nowMicros: s(70)), nowMicros: s(70)).isEmpty)
        // Acknowledgement cannot clear the underlying state.
        tracker.acknowledge()
        #expect(tracker.current?.status == .unprotected)
        // Recovery only after explicit revalidation; the outage is preserved.
        h.fdaEvidence = .granted(verifiedAtMicros: s(200))
        h.lastHeartbeatMicros = s(200)
        let e2 = tracker.observe(policy.evaluate(h, nowMicros: s(200)), nowMicros: s(200))
        #expect(e2.count == 1 && e2[0].kind == .episodeEnded)
        #expect(e2[0].outageStartMicros == s(10) && e2[0].outageEndMicros == s(200))
        #expect(e2[0].disclosure.contains("cannot be backfilled"))
        // A new failure starts a new episode.
        h.clientResult = .errNotPermitted
        h.lastHeartbeatMicros = s(300)
        #expect(tracker.observe(policy.evaluate(h, nowMicros: s(300)), nowMicros: s(300)).count == 1)
    }

    @Test func degradedRaisesNonCriticalHealthEvent() {
        var tracker = HealthEpisodeTracker()
        var h = healthy(at: t0)
        h.eventLossRatio = 0.5
        let ev = tracker.observe(ProtectionPolicy().evaluate(h, nowMicros: t0), nowMicros: t0)
        #expect(ev.count == 1 && ev[0].severity == .high)
    }
}
