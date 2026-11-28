import Foundation
import HachimanActions
import HachimanDomain
import HachimanStore

/// Fetches, verifies and applies the console's signed device policy. Only a
/// verified policy at least as new as the last applied one is used; it is
/// persisted so a restart keeps it, and the applied version is reported in heartbeats.
public actor PolicyApplier {
    static let settingKey = "fleet.policy"
    let store: LocalStore
    let link: FleetLink
    let pipeline: DetectionPipeline
    public private(set) var current: VerifiedConfig?
    /// Called with each verified policy envelope, so root components (the network
    /// filter's blocklist) can verify and apply it themselves.
    let forward: @Sendable (Data, PinnedActionKey, String) async -> Void

    public init(store: LocalStore, link: FleetLink, pipeline: DetectionPipeline,
                forward: @escaping @Sendable (Data, PinnedActionKey, String) async -> Void = { _, _, _ in }) {
        self.store = store
        self.link = link
        self.pipeline = pipeline
        self.forward = forward
    }

    /// Re-applies the last verified policy from the daemon's private store.
    public func restore() async {
        guard let s = try? store.setting(Self.settingKey), let c = try? JSONDecoder().decode(VerifiedConfig.self, from: Data(s.utf8)) else { return }
        await apply(c)
    }

    /// Returns "applied", "unchanged", or why the policy was refused / not fetched.
    @discardableResult
    public func refresh(nowMicros: Int64) async -> String {
        guard let pin = try? await link.ensureActionPin(), let device = await link.enrolledDeviceID else { return "not_ready" }
        let env: Data
        do { env = try await link.fetchConfig() } catch { return "unreachable" }
        let verified: VerifiedConfig
        do {
            verified = try ConfigVerifier(pin: pin, deviceID: device).verify(envelope: env, nowMicros: nowMicros, lastAppliedIssuedAt: current?.issuedAtMicros)
        } catch let r as CommandRejection {
            return r.rawValue
        } catch {
            return "malformed"
        }
        await forward(env, pin, device)
        if let c = current, c.scope == verified.scope, c.version == verified.version, c.disabledRules == verified.disabledRules,
            c.severityOverrides == verified.severityOverrides, c.allowLiveShell == verified.allowLiveShell,
            c.blockedDomains == verified.blockedDomains, c.blockedIPs == verified.blockedIPs
        {
            current = verified  // same content, newer issue time
            persist(verified)
            return "unchanged"
        }
        persist(verified)
        await apply(verified)
        return "applied"
    }

    func apply(_ c: VerifiedConfig) async {
        current = c
        await pipeline.applyPolicy(disabledRules: c.disabledRules, severityOverrides: c.severityOverrides)
    }

    func persist(_ c: VerifiedConfig) {
        if let d = try? JSONEncoder().encode(c) { try? store.setSetting(Self.settingKey, String(decoding: d, as: UTF8.self)) }
    }
}
