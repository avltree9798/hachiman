import AppKit
import HachimanDomain
import HachimanIPC
import SwiftUI
import NetworkExtension
import SystemExtensions

/// Unprivileged SwiftUI client (REQ-ARC-002). It never touches the database;
/// everything goes through the daemon's authenticated, allowlisted XPC service.
@main
struct HachimanApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup("Hachiman") {
            RootView().environment(model).frame(minWidth: 760, minHeight: 520)
                .task { await model.refreshLoop() }
        }
        MenuBarExtra {
            MenuStatusView().environment(model)
        } label: {
            Label(model.status.menuTitle, systemImage: model.status.symbol)
        }
    }
}

struct ProtectionSummary: Equatable {
    var level = "unknown"
    var reasons: [String] = []
    var lastVerified: String?
    var scope = "detection_only"

    /// Missing or expired evidence is unknown, never protected (REQ-EPT-022).
    var menuTitle: String {
        switch level {
        case "protected": "Protected (detection only)"
        case "degraded": "Degraded monitoring"
        case "unprotected": "Not protected"
        default: "Status unknown"
        }
    }
    var symbol: String {
        switch level {
        case "protected": "checkmark.shield"
        case "degraded": "exclamationmark.shield"
        default: "xmark.shield"
        }
    }
}

struct AlertRow: Identifiable, Equatable {
    let id: String, rule: String, severity: String, confidence: String, status: String, summary: String, lastSeen: String, count: Int64
}

@MainActor @Observable
final class AppModel {
    var status = ProtectionSummary()
    var alerts: [AlertRow] = []
    var daemonReachable = false
    var activation = ExtensionActivator()
    var isolation = NetworkIsolationSetup()
    let client = DaemonClient()

    func refresh() async {
        if let s = await client.call(#"{"v":1,"method":"status"}"#) {
            daemonReachable = true
            status = ProtectionSummary(level: s["status"]?.stringValue ?? "unknown",
                                       reasons: s["reasons"]?.arrayValue?.compactMap(\.stringValue) ?? [],
                                       lastVerified: s["last_verified_at"]?.stringValue)
        } else {
            daemonReachable = false
            status = ProtectionSummary()  // unreachable daemon → unknown
        }
        if let a = await client.call(#"{"v":1,"method":"list_alerts","limit":100}"#), let items = a["items"]?.arrayValue {
            alerts = items.compactMap { i in
                guard let id = i["alert_id"]?.stringValue else { return nil }
                return AlertRow(id: id, rule: i["rule_id"]?.stringValue ?? "", severity: i["severity"]?.stringValue ?? "",
                                confidence: i["confidence"]?.stringValue ?? "", status: i["status"]?.stringValue ?? "",
                                summary: i["summary"]?.stringValue ?? "", lastSeen: i["last_seen_at"]?.stringValue ?? "", count: i["count"]?.intValue ?? 0)
            }
        }
    }

    func refreshLoop() async {
        while !Task.isCancelled {
            await refresh()
            try? await Task.sleep(for: .seconds(15))
        }
    }

    func acknowledge(_ id: String) async {
        guard id.utf8.count == 36 else { return }
        _ = await client.call(#"{"v":1,"method":"set_alert_status","alert_id":"\#(id)","status":"acknowledged"}"#)
        await refresh()
    }
}

/// XPC client for the daemon UI service. Replies are parsed with the strict, bounded parser.
final class DaemonClient: @unchecked Sendable {
    func call(_ json: String) async -> JSONValue? {
        // Privileged lookup + pinned daemon signature. Without a build-time Team ID
        // there is no connection, and the UI shows status as unknown.
        guard let xpc = XPCClientConfiguration.forMainBundle(service: XPCServices.ui) else { return nil }
        return await withCheckedContinuation { (cont: CheckedContinuation<JSONValue?, Never>) in
            let box = ConnectionBox(xpc.makeConnection())
            let conn = box.conn
            conn.resume()
            let once = Once()
            let proxy = conn.remoteObjectProxyWithErrorHandler { _ in
                if once.claim() { cont.resume(returning: nil) }
                box.invalidate()
            } as? HachimanDaemonXPC
            guard let proxy else {
                if once.claim() { cont.resume(returning: nil) }
                return
            }
            proxy.request(Data(json.utf8)) { reply in
                let value = try? StrictJSON.parse(reply, maxBytes: XPCServices.maxPayload)
                if once.claim() { cont.resume(returning: value?["error"] == nil ? value : nil) }
                box.invalidate()
            }
        }
    }
}

/// `invalidate()` is thread-safe on NSXPCConnection; it is the only operation used across threads.
final class ConnectionBox: @unchecked Sendable {
    let conn: NSXPCConnection
    init(_ c: NSXPCConnection) { conn = c }
    func invalidate() { conn.invalidate() }
}

final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func claim() -> Bool { lock.withLock { defer { done = true }; return !done } }
}

/// Activates the first-party ES system extension through the documented
/// SystemExtensions API (REQ-EPT-003). Pending approval, denial and
/// replacement are each handled explicitly.
@MainActor @Observable
final class ExtensionActivator: NSObject, OSSystemExtensionRequestDelegate {
    enum State: Equatable { case idle, submitted, needsApproval, activated, failed(String), willCompleteAfterReboot }
    var state: State = .idle
    let identifier: String

    init(identifier: String = HachimanIdentity.sensor) { self.identifier = identifier }

    func activate() {
        let req = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
        req.delegate = self
        OSSystemExtensionManager.shared.submitRequest(req)
        state = .submitted
    }

    nonisolated func request(_ r: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .replace }
    nonisolated func requestNeedsUserApproval(_ r: OSSystemExtensionRequest) { Task { @MainActor in self.state = .needsApproval } }
    nonisolated func request(_ r: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in self.state = result == .completed ? .activated : .willCompleteAfterReboot }
    }
    nonisolated func request(_ r: OSSystemExtensionRequest, didFailWithError error: any Error) {
        let msg = error.localizedDescription
        Task { @MainActor in self.state = .failed(msg) }
    }
}

struct RootView: View {
    @Environment(AppModel.self) var model
    var body: some View {
        NavigationSplitView {
            List {
                NavigationLink("Overview") { OverviewView() }
                NavigationLink("Alerts") { AlertsView() }
                NavigationLink("Setup") { OnboardingView() }
            }
        } detail: {
            OverviewView()
        }
    }
}

struct StatusBadge: View {
    let summary: ProtectionSummary
    var body: some View {
        // The state is in text and symbol, not colour alone (NFR-14).
        Label(summary.menuTitle, systemImage: summary.symbol)
            .font(.title2.bold())
            .padding(10)
            .background(summary.level == "protected" ? Color.green.opacity(0.15) : Color.orange.opacity(0.18), in: .rect(cornerRadius: 8))
            .accessibilityLabel("Protection status: \(summary.menuTitle)")
    }
}

struct OverviewView: View {
    @Environment(AppModel.self) var model
    var body: some View {
        Form {
            Section {
                StatusBadge(summary: model.status)
                if !model.daemonReachable { Text("The Hachiman daemon is not reachable, so protection status is unknown.") }
                if let v = model.status.lastVerified { LabeledContent("Last verified", value: v) }
                Text("Hachiman detects and records suspicious activity. It does not block or prevent it.").font(.footnote).foregroundStyle(.secondary)
            }
            if !model.status.reasons.isEmpty {
                Section("What needs attention") {
                    ForEach(model.status.reasons, id: \.self) { r in
                        VStack(alignment: .leading) {
                            Text(Remediation.title(r)).bold()
                            Text(Remediation.guidance(r)).font(.callout)
                        }
                    }
                }
            }
            Section("Recent alerts") { Text("\(model.alerts.count) local alerts") }
        }
        .formStyle(.grouped)
        .navigationTitle("Overview")
    }
}

enum Remediation {
    static func title(_ code: String) -> String { code.replacingOccurrences(of: "_", with: " ").capitalized }
    static func guidance(_ code: String) -> String {
        switch code {
        case "fda_missing", "fda_revoked", "fda_unknown", "fda_verification_stale":
            "Open System Settings › Privacy & Security › Full Disk Access and turn on “Hachiman Sensor” (the signed system extension). Only the sensor needs Full Disk Access."
        case "extension_awaiting_approval": "Open System Settings › General › Login Items & Extensions and allow the Hachiman Sensor endpoint security extension."
        case "extension_not_installed", "extension_denied": "Open Setup and install the sensor extension. An administrator must approve it."
        case "es_not_entitled": "This build isn't signed with Apple's Endpoint Security entitlement. Install an official signed release."
        case "sensor_health_stale", "sensor_stopped", "ipc_disconnected": "The sensor isn't reporting. Restarting the Mac re-establishes the sensor session. Events during the outage can't be recovered."
        default: "See the Hachiman documentation for this status."
        }
    }
}

struct AlertsView: View {
    @Environment(AppModel.self) var model
    var body: some View {
        Table(model.alerts) {
            TableColumn("Severity", value: \.severity)
            TableColumn("Rule", value: \.rule)
            TableColumn("Summary", value: \.summary)
            TableColumn("Count") { Text("\($0.count)") }
            TableColumn("Last seen", value: \.lastSeen)
            TableColumn("Status", value: \.status)
        }
        .contextMenu(forSelectionType: AlertRow.ID.self) { ids in
            Button("Acknowledge") { for id in ids { Task { await model.acknowledge(id) } } }
        }
        .navigationTitle("Alerts")
    }
}

struct OnboardingView: View {
    @Environment(AppModel.self) var model
    var body: some View {
        Form {
            Section("1. Install the sensor extension") {
                Button("Install Hachiman Sensor") { model.activation.activate() }
                Text(String(describing: model.activation.state)).font(.footnote)
            }
            Section("2. Approve the extension") {
                Text("An administrator must allow the extension in System Settings › General › Login Items & Extensions.")
            }
            Section("3. Grant Full Disk Access to the sensor only") {
                Text("Hachiman never grants this permission itself and never edits privacy databases.")
                Button("Open Full Disk Access settings") {
                    if let u = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") { NSWorkspace.shared.open(u) }
                }
            }
            Section("4. Enable network isolation") {
                Text("Lets an administrator cut this Mac off from everything except the Hachiman console during an incident. It does nothing until isolation is requested.")
                Button("Install network filter") { model.isolation.install() }
                Text(String(describing: model.isolation.activation.state)).font(.footnote)
                Button("Turn on network filter") { Task { await model.isolation.enableFilter() } }
                Text(String(describing: model.isolation.filter)).font(.footnote)
            }
            Section("5. Verify live protection") {
                StatusBadge(summary: model.status)
                Button("Re-check now") { Task { await model.refresh() } }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Setup")
    }
}

struct MenuStatusView: View {
    @Environment(AppModel.self) var model
    var body: some View {
        Text(model.status.menuTitle)
        if let v = model.status.lastVerified { Text("Verified \(v)") }
        Divider()
        Button("Open Hachiman") { NSApp.activate() }
        Button("Quit") { NSApp.terminate(nil) }
    }
}


/// Network isolation: installs the content-filter system extension, then enables
/// its filter configuration (macOS asks an administrator once). The filter is a
/// pass-through until the console sends a signed isolate command.
@MainActor @Observable
final class NetworkIsolationSetup {
    enum State: Equatable { case idle, enabling, enabled, failed(String) }
    let activation = ExtensionActivator(identifier: HachimanIdentity.netfilter)
    var filter: State = .idle

    func install() { activation.activate() }

    func enableFilter() async {
        filter = .enabling
        let m = NEFilterManager.shared()
        do {
            try await m.loadFromPreferences()
            if m.providerConfiguration == nil {
                let c = NEFilterProviderConfiguration()
                c.filterSockets = true
                c.filterPackets = false
                m.providerConfiguration = c
            }
            m.localizedDescription = "Hachiman network isolation"
            m.isEnabled = true
            try await m.saveToPreferences()
            filter = .enabled
        } catch {
            filter = .failed(error.localizedDescription)
        }
    }
}
