import BackgroundTasks
import CoreLocation
import HachimanDomain
import HachimanMobileThreat
import HachimanPosture
import HachimanThreatIntel
import SafariServices
import SwiftUI
import UIKit

/// Hachiman mobile threat defence for iOS. Uses only Apple-sanctioned APIs:
/// Safari content blocking, SMS filtering, device-integrity and network checks.
/// No VPN tunnel, no traffic interception, and no scanning of other apps.
/// Owns the models so a silent push can run a scan even when no window is open.
@MainActor
final class AppDelegate: NSObject, UIApplicationDelegate {
    let model = ProtectionModel()
    let fleet = FleetModel()
    private var lastOnDemand: Date?

    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        // Background pushes need no notification permission: they never show anything to the user.
        application.registerForRemoteNotifications()
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        fleet.pushToken = OnDemandScan.tokenHex(deviceToken)
        Task { await fleet.uploadPushToken() }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        fleet.pushToken = nil
    }

    /// The console asked for a scan. iOS gives us about 30 seconds.
    func application(_ application: UIApplication, didReceiveRemoteNotification userInfo: [AnyHashable: Any]) async -> UIBackgroundFetchResult {
        guard OnDemandScan.isScanRequest(userInfo), OnDemandScan.shouldRun(lastRun: lastOnDemand, now: Date()) else { return .noData }
        lastOnDemand = Date()
        await model.backgroundScan()
        await fleet.reportScan(model)
        return .newData
    }
}

@main
struct HachimanMobileApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    private var model: ProtectionModel { delegate.model }
    private var fleet: FleetModel { delegate.fleet }
    @Environment(\.scenePhase) private var phase

    /// Asks iOS to wake Hachiman again (it decides when; at most every 15 minutes).
    nonisolated static func scheduleRefresh() {
        let req = BGAppRefreshTaskRequest(identifier: BackgroundRefresh.taskIdentifier)
        req.earliestBeginDate = BackgroundRefresh.earliestBegin(after: Date())
        try? BGTaskScheduler.shared.submit(req)
    }

    var body: some Scene {
        WindowGroup {
            TabView {
                ProtectionView().tabItem { Label("Protection", systemImage: "shield.lefthalf.filled") }
                CheckLinkView().tabItem { Label("Check a link", systemImage: "link") }
                FleetView().tabItem { Label("Fleet", systemImage: "building.2") }
                CoverageView().tabItem { Label("Coverage", systemImage: "info.circle") }
            }
            .environment(model)
            .environment(fleet)
            .task {
                await model.start()
                Self.scheduleRefresh()
            }
            .onChange(of: model.lastScan) {
                // Every completed scan reports to the console once (no-op when not enrolled).
                Task { await fleet.reportScan(model) }
            }
        }
        .onChange(of: phase) { _, p in if p == .background { Self.scheduleRefresh() } }
        // Woken by iOS while closed or in the background: scan, report, book the next run.
        .backgroundTask(.appRefresh(BackgroundRefresh.taskIdentifier)) {
            Self.scheduleRefresh()
            await model.backgroundScan()
            await fleet.reportScan(model)
        }
    }
}

@MainActor @Observable
final class ProtectionModel: NSObject, CLLocationManagerDelegate {
    static let safariExtensionID = "uk.co.avltree9798.hachiman.companion.safari"
    static let adBlockingExtensionID = "uk.co.avltree9798.hachiman.companion.adblock"

    var summary = RiskSummary(findings: [])
    var lastScan: Date?
    var scanning = false
    var safariProtectionOn: Bool?
    var adBlockingOn: Bool?
    var pack: IOCPack?
    var wifiAllowed = false
    private let location = CLLocationManager()

    func start() async {
        location.delegate = self
        wifiAllowed = [.authorizedWhenInUse, .authorizedAlways].contains(location.authorizationStatus)
        pack = SharedIndicators.loadPack()
        await installProtectionData()
        await scan()
    }

    /// After the fleet sync stored a new verified malicious-domain list.
    func reloadThreatData() async {
        pack = SharedIndicators.loadPack()
        await installProtectionData()
    }

    /// After the fleet sync stored a new verified ad list.
    func reloadAdBlocking() async {
        try? await SFContentBlockerManager.reloadContentBlocker(withIdentifier: Self.adBlockingExtensionID)
    }

    /// Writes verified indicator data where the extensions can read it, rebuilds the Safari rules, and reloads them.
    func installProtectionData() async {
        // The extensions read the verified pack the updater stored (or the bundled one) through SharedIndicators.
        guard let pack else { return }
        let domains = Array(pack.sets[SharedIndicators.setID]?.entries ?? [])
        if let rules = try? ContentBlockerRules.build(domains: domains), let url = SharedIndicators.blockerURL {
            try? rules.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
        try? await SFContentBlockerManager.reloadContentBlocker(withIdentifier: Self.safariExtensionID)
        try? await SFContentBlockerManager.reloadContentBlocker(withIdentifier: Self.adBlockingExtensionID)  // picks up a new list after an app update
        safariProtectionOn = (try? await SFContentBlockerManager.stateOfContentBlocker(withIdentifier: Self.safariExtensionID))?.isEnabled
        adBlockingOn = (try? await SFContentBlockerManager.stateOfContentBlocker(withIdentifier: Self.adBlockingExtensionID))?.isEnabled
    }

    func scan() async {
        scanning = true
        defer { scanning = false }
        var findings = DeviceIntegrity.assess(Probes.deviceIntegrity())
        // Anti-hiding: compare hookable views with direct system calls and the raw dyld table.
        findings += AntiTamper.assess(TamperProbe.collect(
            paths: DeviceIntegrity.artefactPaths,
            sandboxProbePath: "/private/var/mobile/hachiman-probe-\(UUID().uuidString)"))
        let wifi: NetworkRisk.WiFi = wifiAllowed ? await Probes.wifiSecurity() : .unknown
        findings += NetworkRisk.assess(.init(tls: await Probes.tlsChecks(), proxyConfigured: Probes.proxyConfigured(), wifi: wifi))
        if safariProtectionOn == false {
            findings.append(Finding(
                id: "web.safari_protection_off", category: .web, severity: .low, title: "Safari web protection is off",
                detail: "Known phishing and malicious sites won't be blocked in Safari.",
                remediation: "Settings › Apps › Safari › Extensions › Hachiman Web Protection › turn on."))
        }
        safariProtectionOn = (try? await SFContentBlockerManager.stateOfContentBlocker(withIdentifier: Self.safariExtensionID))?.isEnabled ?? safariProtectionOn
        summary = RiskSummary(findings: findings)
        lastScan = Date()
    }

    func requestWiFiChecks() { location.requestWhenInUseAuthorization() }

    /// Background refresh: the same checks without UI work; indicators load on first use.
    func backgroundScan() async {
        wifiAllowed = [.authorizedWhenInUse, .authorizedAlways].contains(location.authorizationStatus)
        if pack == nil { pack = SharedIndicators.loadPack() }
        await scan()
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let allowed = [.authorizedWhenInUse, .authorizedAlways].contains(manager.authorizationStatus)
        Task { @MainActor in
            self.wifiAllowed = allowed
            if allowed { await self.scan() }
        }
    }

    var indicatorSummary: String {
        guard let pack, let set = pack.sets[SharedIndicators.setID], !set.provenance.hasPrefix("PLACEHOLDER") else {
            return "No threat data yet, so web and SMS protection can't block anything. Connect to your console (Fleet tab) to download it."
        }
        let n = set.entries.count
        let base = "\(n.formatted()) malicious domain\(n == 1 ? "" : "s") (\(set.provenance))"
        return pack.stale.isEmpty ? base : base + ". This data has expired; Hachiman will update it when online."
    }
}

// MARK: - Protection

struct ProtectionView: View {
    @Environment(ProtectionModel.self) var model
    @Environment(FleetModel.self) var fleet
    var body: some View {
        NavigationStack {
            List {
                Section { RiskHeader(summary: model.summary, lastScan: model.lastScan, scanning: model.scanning) { Task { await model.scan() } } }
                if !model.summary.findings.isEmpty {
                    Section("Findings") { ForEach(model.summary.findings) { FindingRow(finding: $0) } }
                }
                Section("Protection") {
                    ProtectionRow(title: "Safari web protection", symbol: "safari",
                                  state: model.safariProtectionOn.map { $0 ? .on : .off } ?? .unknown,
                                  help: "Blocks known phishing and malicious sites in Safari. Turn on in Settings › Apps › Safari › Extensions › Hachiman Web Protection.")
                    ProtectionRow(title: "Ad blocking", symbol: "rectangle.slash",
                                  state: model.adBlockingOn.map { $0 ? .on : .off } ?? .unknown,
                                  help: "Hides ads and blocks ad and tracker domains in Safari. Separate from web protection. Turn on in Settings › Apps › Safari › Extensions › Hachiman Ad Blocking. The list comes from your console (Fleet tab). Ads inside YouTube videos can't be blocked by Safari content blockers.")
                    ProtectionRow(title: "SMS link filtering", symbol: "message", state: .setup,
                                  help: "Texts from unknown senders that link to known malicious sites go to Junk. Turn on in Settings › Apps › Messages › Unknown & Spam › SMS Filtering › Hachiman. iOS doesn't let apps read this setting.")
                    ProtectionRow(title: "Network attack checks", symbol: "network.badge.shield.half.filled", state: .on,
                                  help: "Detects intercepted encrypted traffic and configured proxies every time you scan.")
                    ProtectionRow(title: "Wi-Fi security check", symbol: "wifi", state: model.wifiAllowed ? .on : .off,
                                  help: "Flags open, unencrypted Wi-Fi. iOS requires location permission to read Wi-Fi details; Hachiman doesn't use or store your location.")
                    if !model.wifiAllowed { Button("Allow Wi-Fi checks") { model.requestWiFiChecks() } }
                }
                Section("Lists") {
                    Text(model.indicatorSummary).font(.callout)
                    if let s = fleet.content.threatStatus { Text(s).font(.footnote).foregroundStyle(.secondary) }
                    if let s = fleet.content.adStatus { Text(s).font(.footnote).foregroundStyle(.secondary) }
                }
            }
            .navigationTitle("Hachiman")
            .refreshable { await model.scan() }
        }
    }
}

struct RiskHeader: View {
    let summary: RiskSummary
    let lastScan: Date?
    let scanning: Bool
    let onScan: () -> Void

    var style: (String, Color) {
        switch summary.level {
        case .noIssuesFound: ("checkmark.shield.fill", .green)
        case .low: ("shield.lefthalf.filled", .blue)
        case .medium: ("exclamationmark.shield.fill", .orange)
        case .high, .critical: ("xmark.shield.fill", .red)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 14) {
                Image(systemName: style.0).font(.system(size: 44)).foregroundStyle(style.1).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(summary.headline).font(.headline)
                    Text(summary.findings.isEmpty ? "Checks passed" : "\(summary.findings.count) finding\(summary.findings.count == 1 ? "" : "s")")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
            }
            .accessibilityElement(children: .combine)
            HStack {
                if let lastScan { Text("Scanned \(lastScan, style: .relative) ago").font(.caption).foregroundStyle(.secondary) }
                Spacer()
                Button(action: onScan) {
                    if scanning { ProgressView() } else { Label("Scan now", systemImage: "arrow.clockwise") }
                }
                .buttonStyle(.borderedProminent).disabled(scanning)
            }
        }
        .padding(.vertical, 6)
    }
}

struct FindingRow: View {
    let finding: Finding
    var color: Color {
        switch finding.severity {
        case .critical, .high: .red
        case .medium: .orange
        default: .blue
        }
    }
    var body: some View {
        DisclosureGroup {
            VStack(alignment: .leading, spacing: 8) {
                Text(finding.detail).font(.callout)
                Label(finding.remediation, systemImage: "wrench.and.screwdriver").font(.callout).foregroundStyle(.secondary)
            }
            .padding(.vertical, 4)
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(finding.title).font(.body.weight(.medium))
                Text(finding.severity.rawValue.capitalized).font(.caption.weight(.semibold)).foregroundStyle(color)
            }
            .accessibilityLabel("\(finding.title), \(finding.severity.rawValue) severity")
        }
    }
}

struct ProtectionRow: View {
    enum State { case on, off, setup, unknown }
    let title: String
    let symbol: String
    let state: State
    let help: String
    var badge: (String, Color) {
        switch state {
        case .on: ("On", .green)
        case .off: ("Off", .orange)
        case .setup: ("Set up", .blue)
        case .unknown: ("Unknown", .secondary)
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Label(title, systemImage: symbol)
                Spacer()
                Text(badge.0).font(.caption.weight(.semibold)).foregroundStyle(badge.1)
            }
            Text(help).font(.caption).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Check a link

struct CheckLinkView: View {
    @Environment(ProtectionModel.self) var model
    @State private var input = ""
    @State private var last: URLCheckResult?
    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Paste a link or domain", text: $input)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    Button("Check") {
                        last = model.pack.map { URLChecker(pack: $0, setID: SharedIndicators.setID).check(input) }
                            ?? URLCheckResult(verdict: .unknown, hostname: nil, matchedIndicator: nil)
                    }
                    .disabled(input.isEmpty)
                } footer: {
                    Text("Checked on this device against the same threat data that protects Safari and Messages.")
                }
                if let r = last {
                    Section("Result") {
                        Text(Self.title(r.verdict)).font(.headline)
                        if let h = r.hostname { LabeledContent("Domain", value: h) }
                    }
                }
            }
            .navigationTitle("Check a link")
        }
    }
    static func title(_ v: URLCheckResult.Verdict) -> String {
        switch v {
        case .match: "Known malicious: don't open"
        case .noMatch: "Not on the threat list (that doesn't guarantee it's safe)"
        case .unknown: "Unknown: no threat data"
        case .unsupported: "Can't check this input"
        }
    }
}

// MARK: - Coverage

struct CoverageView: View {
    var body: some View {
        NavigationStack {
            List {
                Section("Protects against") {
                    Text("Phishing and malicious sites in Safari")
                    Text("Malicious links in texts from unknown senders")
                    Text("Intercepted encrypted traffic and rogue proxies")
                    Text("Open Wi-Fi, a missing passcode, jailbreaks and code injection")
                }
                Section("Limits of iOS") {
                    Text("iOS doesn't let any app list or scan other installed apps.")
                    Text("Web protection covers Safari. Other browsers and in-app browsers aren't covered without managed (MDM) network filtering.")
                    Text("No findings means these checks passed. It isn't a guarantee that the device is uncompromised.")
                }
            }
            .navigationTitle("Coverage")
        }
    }
}
