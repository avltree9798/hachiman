/** Mirrors HachimanMobileThreat finding IDs (Swift) so the console can explain them. */
export const FINDINGS: Record<string, { title: string; remediation: string }> = {
  "network.tls_interception": { title: "Encrypted traffic is being intercepted", remediation: "Disconnect from the network. Remove unknown profiles and certificates under Settings › General › VPN & Device Management and Certificate Trust Settings." },
  "network.proxy": { title: "Web proxy configured", remediation: "If it isn't your organisation's proxy: Settings › Wi-Fi › (i) › Configure Proxy › Off." },
  "network.open_wifi": { title: "Connected to an open Wi-Fi network", remediation: "Use mobile data or a password-protected network for sensitive work." },
  "device.no_passcode": { title: "No passcode set", remediation: "Settings › Face ID & Passcode › Turn Passcode On." },
  "device.jailbreak_likely": { title: "Device integrity compromised", remediation: "Restore the device with the latest iOS and reinstall apps from the App Store." },
  "device.instrumentation": { title: "Code injection detected", remediation: "Remove tweak or instrumentation tools. Restore the device if they weren't installed deliberately." },
  "device.integrity_anomaly": { title: "Possible jailbreak artefact", remediation: "If the device wasn't jailbroken intentionally, restore it with the latest iOS." },
  "device.debugger_attached": { title: "Debugger attached to Hachiman", remediation: "Close development or instrumentation tools and restart Hachiman." },
  "web.safari_protection_off": { title: "Safari web protection is off", remediation: "Settings › Apps › Safari › Extensions › Hachiman Web Protection › On." },
  "device.hiding_detected": { title: "Jailbreak hiding tool detected", remediation: "Treat as compromised: remove from work use and restore iOS from a computer." },
  "device.tweak_injection": { title: "Code is being injected into apps", remediation: "Restore iOS from a computer to remove the jailbreak, then reinstall Hachiman." },
  "device.system_hooks": { title: "System functions have been hooked", remediation: "Restore iOS from a computer to remove the modification." },
  "device.sandbox_broken": { title: "App sandbox is broken", remediation: "Treat as compromised and restore iOS from a computer." },
  "device.code_signature_invalid": { title: "App code signature isn't valid", remediation: "Reinstall Hachiman; restore iOS if it persists." },
};

export const COVERAGE_LABELS: Record<string, string> = {
  "web.safari": "Safari web protection", "sms.filter": "SMS link filtering", "network.tls": "TLS interception checks",
  "network.wifi": "Wi-Fi security check", "device.integrity": "Device integrity checks",
  // macOS sensor (Endpoint Security subscriptions and sensor state)
  "es.exec": "Process launches", "es.fork": "Process forks", "es.exit": "Process exits",
  "es.btm_launch_item_add": "Login & launch items added", "es.btm_launch_item_remove": "Login & launch items removed",
  "es.xp_malware_detected": "XProtect malware detections", "es.xp_malware_remediated": "XProtect malware removals",
  "es.gatekeeper_user_override": "Gatekeeper overrides", "es.tcc_modify": "Privacy permission changes",
  "sensor.extension": "Sensor extension", "sensor.es_client": "Endpoint Security client", "sensor.fda": "Full Disk Access",
  "sensor.ipc": "Sensor-to-daemon link", "sensor.session": "Sensor session",
};

const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 };
export const severityRank = (s: string) => RANK[s] ?? -1;

export function findingsFromPosture(posture: Record<string, unknown> | null): { id: string; severity: string; title: string; remediation: string | null }[] {
  if (!posture) return [];
  return Object.entries(posture)
    .filter(([k, v]) => k !== "risk_level" && k !== "findings" && typeof v === "string" && v in RANK)
    .map(([id, severity]) => {
      const info = FINDINGS[id];
      return { id, severity: severity as string, title: info?.title ?? id, remediation: info?.remediation ?? null };
    })
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.id.localeCompare(b.id));
}
