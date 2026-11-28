import HachimanDomain
import HachimanMobileThreat
import HachimanSync
import SwiftUI
import UIKit

/// Optional fleet enrolment (REQ-PRD-004). The one-time token is exchanged for
/// a device credential kept in the Keychain (this device only, never synced).
/// The token itself is never stored.
@MainActor @Observable
final class FleetModel {
    static let agentVersion = "1.0.0"
    private let store = KeychainCredentialStore()
    private let urlKey = "fleet.console_url"

    var consoleURL: String = UserDefaults.standard.string(forKey: "fleet.console_url") ?? ""
    var deviceID: String?
    var status: String?
    var lastSync: Date?
    var integrity: String?
    private var gate = ReportGate()
    let content = ContentSync()
    /// APNs token for on-demand scans; uploaded whenever it changes.
    var pushToken: String?
    private let uploadedTokenKey = "push.uploaded_token"
    /// Must match the app's aps-environment entitlement (development while the app is development-signed).
    static let pushEnvironment = "development"

    func uploadPushToken() async {
        guard enrolled, let token = pushToken, token != UserDefaults.standard.string(forKey: uploadedTokenKey),
            let stored = try? store.load(), let api = try? client()
        else { return }
        let body: JSONValue = ["token": .string(token), "environment": .string(Self.pushEnvironment)]
        if let r = try? await api.post("/api/v1/device/push-token", body: body, credential: stored.credential), r.status == 200 {
            UserDefaults.standard.set(token, forKey: uploadedTokenKey)
        }
    }

    /// Reports a completed scan exactly once (foreground and background both call this),
    /// then fetches any newer ad or malicious-domain list the console has published.
    func reportScan(_ model: ProtectionModel) async {
        guard gate.shouldReport(scanAt: model.lastScan) else { return }
        await report(model.summary, safariOn: model.safariProtectionOn, wifiCheck: model.wifiAllowed)
        await syncLists(model)
    }

    func syncLists(_ model: ProtectionModel) async {
        guard enrolled, let stored = try? store.load(), let api = try? client() else { return }
        await content.run(api: api, credential: stored.credential, deviceID: stored.deviceID, protection: model)
    }
    var busy = false

    init() { deviceID = (try? store.load())?.deviceID }
    var enrolled: Bool { deviceID != nil }

    private func client() throws -> APIClient {
        let url = try FleetReport.consoleURL(consoleURL)
        return try APIClient(baseURL: url, transport: URLSessionTransport(allowedHost: url.host!))
    }

    func enrol(token: String) async {
        busy = true
        defer { busy = false }
        do {
            let api = try client()
            let body: JSONValue = ["token": .string(token.trimmingCharacters(in: .whitespacesAndNewlines)), "platform": "ios",
                                   "os_version": .string(UIDevice.current.systemVersion), "agent_version": .string(Self.agentVersion)]
            let resp = try await api.post("/api/v1/devices/enrol", body: body, credential: nil)
            guard resp.status == 201, let o = try? StrictJSON.parse(resp.body, maxBytes: 16_384),
                let id = o["device_id"]?.stringValue, let cred = o["credential"]?.stringValue
            else {
                status = resp.status == 401 ? "That token is invalid, expired or already used. Create a new one in the console."
                    : resp.status == 302 || resp.status == 403 ? "The console is blocking device traffic. Check the Access bypass for /api/v1/devices/enrol."
                    : "Enrolment failed (HTTP \(resp.status))."
                return
            }
            try store.save(Credential(token: cred), deviceID: id)
            UserDefaults.standard.set(try FleetReport.consoleURL(consoleURL).absoluteString, forKey: urlKey)
            deviceID = id
            status = "Connected"
        } catch let e as FleetReport.Error {
            status = e.reason
        } catch {
            status = "Couldn't reach the console. Check the address and your connection."
        }
    }

    func report(_ summary: RiskSummary, safariOn: Bool?, wifiCheck: Bool) async {
        guard enrolled, let stored = try? store.load(), let api = try? client() else { return }
        let hb = FleetReport.heartbeat(summary: summary, safariProtectionOn: safariOn, wifiCheck: wifiCheck,
                                       osVersion: UIDevice.current.systemVersion, agentVersion: Self.agentVersion,
                                       scannedAtMicros: UTCTimestamp.micros(Date()))
        // Sign the exact bytes we send with the App Attest key (the console won't trust an unsigned report).
        var headers: [String: String] = [:]
        switch await AppAttestor(api: api, credential: stored.credential).assertion(for: hb.canonicalData()) {
        case .signed(let a): headers["X-Hachiman-Assertion"] = a; integrity = "Verified by Apple App Attest"
        case .unsupported: integrity = "App Attest isn't supported on this device"
        case .failed: integrity = "App Attest failed; the console will treat this report as unverified"
        }
        guard let resp = try? await api.post("/api/v1/device/heartbeat", body: hb, credential: stored.credential, headers: headers) else {
            status = "Last report failed: offline"
            return
        }
        switch SyncOutcome.classify(status: resp.status) {
        case .ok:
            lastSync = Date()
            status = "Connected"
            await uploadPushToken()
        case .credentialRejected: status = "The console rejected this device. It may have been revoked. Disconnect and enrol again."
        default: status = "Last report failed (HTTP \(resp.status))"
        }
    }

    func disconnect() {
        try? store.remove()
        AppAttestor.forgetKey()
        content.forget()
        UserDefaults.standard.removeObject(forKey: uploadedTokenKey)
        deviceID = nil
        status = "Disconnected. Local protection keeps working."
    }
}

struct FleetView: View {
    @Environment(FleetModel.self) var fleet
    @Environment(ProtectionModel.self) var protection
    @State private var token = ""

    var body: some View {
        @Bindable var fleet = fleet
        NavigationStack {
            Form {
                if fleet.enrolled {
                    Section {
                        LabeledContent("Console", value: fleet.consoleURL)
                        LabeledContent("Device ID", value: String(fleet.deviceID?.prefix(8) ?? ""))
                        if let s = fleet.lastSync { LabeledContent("Last report") { Text(s, style: .relative) } }
                        if let i = fleet.integrity { LabeledContent("App integrity", value: i) }
                        if let st = fleet.status { Text(st).font(.callout) }
                        Button("Report now") {
                            Task {
                                await fleet.report(protection.summary, safariOn: protection.safariProtectionOn, wifiCheck: protection.wifiAllowed)
                                await fleet.syncLists(protection)
                            }
                        }
                        .disabled(fleet.busy)
                    } footer: {
                        Text("Shared with your organisation: risk level, finding types and protection state. Never shared: links you visit or check, messages, location.")
                    }
                    Section { Button("Disconnect from console", role: .destructive) { fleet.disconnect() } }
                } else {
                    Section {
                        TextField("https://fleet.example.com", text: $fleet.consoleURL)
                            .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL).textContentType(.URL)
                        SecureField("One-time enrolment token", text: $token).textInputAutocapitalization(.never).autocorrectionDisabled()
                        Button {
                            Task {
                                await fleet.enrol(token: token)
                                token = ""
                                if fleet.enrolled {
                                    await fleet.report(protection.summary, safariOn: protection.safariProtectionOn, wifiCheck: protection.wifiAllowed)
                                    await fleet.syncLists(protection)
                                }
                            }
                        } label: { if fleet.busy { ProgressView() } else { Text("Connect") } }
                        .disabled(fleet.busy || token.isEmpty || fleet.consoleURL.isEmpty)
                        if let st = fleet.status { Text(st).font(.callout).foregroundStyle(.orange) }
                    } header: {
                        Text("Connect to your organisation")
                    } footer: {
                        Text("Optional. Hachiman protects this iPhone without a console. Get a token in the console under Devices › Enrol a device. Tokens are single-use and expire after 10 minutes.")
                    }
                }
            }
            .navigationTitle("Fleet")
        }
    }
}
