export type Severity = "informational" | "low" | "medium" | "high" | "critical";
export type AlertStatus = "open" | "acknowledged" | "resolved" | "false_positive";
export type Platform = "macos" | "ios";

export interface Page<T> { items: T[]; next_cursor: string | null }

export interface AlertSummary {
  id: string; device_id: string; platform: Platform; rule_id: string; rule_version: number; reported_severity: Severity;
  confidence: string; first_seen_at: string; last_seen_at: string; count: number; status: AlertStatus; version: number;
  summary: string; cloud_created_at: string;
}
export interface DeviceDetailData extends Device {
  created_at: string;
  connectivity: string | null;
  coverage: { coverage?: Record<string, string>; counters?: Record<string, number> } | null;
  posture: Record<string, string | number | boolean | null> | null;
  recent_alerts: { id: string; rule_id: string; reported_severity: Severity; status: AlertStatus; summary: string; count: number; cloud_created_at: string }[];
  push?: { registered: boolean; last_sent_at: string | null; last_result: string | null };
}
export interface Note { id: string; author_id: string; text: string; created_at: string }
export interface AlertDetailData extends AlertSummary { evidence: unknown; evidence_scope: string; notes: Note[]; target_sha256?: string | null }

export interface Device {
  id: string; label: string | null; platform: Platform; os_version: string | null; agent_version: string | null; status: string;
  last_seen_at: string | null; protection_status: string | null; protection_reason: string | null; fda_state: string | null;
  fda_reported_verified_at: string | null; fda_valid_until: string | null; policy_version: string | null;
  liveness: "live" | "stale" | "never" | "revoked"; current_protection: string; last_reported_protection: string;
  receipt_age_seconds: number | null; reason: string | null; group?: GroupRef | null;
  integrity_state?: "verified" | "unverified" | "failed" | null; integrity_reason?: string | null;
}
export type ActionName = "collect_diagnostics" | "collect_processes" | "collect_software" | "collect_network" | "contain_executable" | "isolate" | "release" | "kill_process" | "quarantine_file"
  | "kill_process_tree" | "remove_persistence" | "collect_forensics" | "scan_files";
export type ActionStatus = "pending" | "delivered" | "succeeded" | "failed" | "rejected" | "cancelled" | "expired";
export interface ActionRecord {
  id: string; device_id: string; group_id: string | null; action: ActionName; params: Record<string, unknown>; reason: string | null;
  issued_by: string; status: ActionStatus; created_at: string; not_after: string; delivered_at: string | null; completed_at: string | null;
  result: { status: string; detail: string | null; output: Record<string, unknown> | null } | null;
}
export interface RuleInfo { id: string; title: string; description: string; severity: Severity; confidence: string; platforms: string[]; attack: string[] }
export interface PolicySettings {
  disabled_rules: string[]; severity_overrides: Record<string, Severity>; allow_live_shell: boolean; blocked_domains: string[]; blocked_ips: string[];
  auto_response: Record<string, "contain" | "contain_and_quarantine">;
}
export interface GroupPolicy { scope: string; name: string; settings: PolicySettings; version: number; updated_at: string | null }
export interface ShellSessionInfo {
  id: string; device_id: string; opened_by: string; reason: string; status: "pending" | "active" | "closed"; close_reason: string | null;
  command_id: string; created_at: string; expires_at: string; started_at: string | null; closed_at: string | null; bytes: number;
}
export type HuntType = "sha256" | "bundle_id" | "persistence_label" | "path";
export interface HuntRow { id: string; type: HuntType; value: string; group_id: string | null; created_by?: string; created_at: string; targeted: number }
export interface HuntDetail extends HuntRow {
  summary: { devices: number; completed: number; with_matches: number };
  devices: { device_id: string; label: string | null; status: string; matches: Record<string, unknown>[]; detail: string | null }[];
}
export interface GroupRef { id: string; name: string }
export interface Group { id: string; name: string; description: string | null; device_count: number; created_at: string; updated_at: string }

export interface Overview {
  generated_at: string;
  history: { day: string; state: "complete" | "pending"; counts?: { platform: Platform; severity: Severity; count: number }[] }[];
  history_basis: string;
  today: { day: string; count: number; exact: boolean; label: string; by_severity: Record<string, number>; by_platform: Record<string, number> };
  unresolved: { count: number; exact: boolean; label: string };
  devices: { exact: boolean; live: number; stale: number; current_protected: number; current_unknown: number };
}

export interface Incident {
  id: string; correlation_rule_id: string; first_seen_at: string; last_seen_at: string; severity: Severity; status: AlertStatus;
  version: number; summary: string; explanation: string; confidence: string; platforms: string; created_at: string;
  alert_ids?: string[]; device_ids?: string[];
}
export interface Me { id: string; role: "admin" | "analyst" | "viewer"; email: string | null; deployment_id: string; profile: string }
export interface AuditEntry { id: string; actor_type: string; actor_id: string; action: string; target_id: string | null; outcome: string; request_id: string; detail: string | null; created_at: string }
export interface PolicyRow { epoch: number; version: number; digest: string; predecessor_digest: string | null; state: string; created_at: string }

export interface ContentListVersion {
  id: string; name: string; version: number; status: "draft" | "published" | "superseded";
  size: number; chunk_count: number; rule_count: number; created_by: string; created_at: string; published_at: string | null;
}
export interface ContentListsOverview {
  lists: ContentListVersion[];
  threat: { host_count: number; configured: boolean; last_run_at: string | null; last_success_at: string | null; last_error: string | null };
}

export interface AgentRelease { version: string; sha256: string; size: number; created_at: string }
export interface AgentUpdatesOverview {
  releases: AgentRelease[]; available: string[]; auto_update: boolean; target_version: string | null;
  fleet_versions: Record<string, number>; bucket_configured: boolean;
}

export type ChannelKind = "slack" | "discord" | "webhook";
export interface NotificationChannel {
  id: string; name: string; kind: ChannelKind; url: string; min_severity: Severity; include_evidence: boolean; enabled: boolean;
  has_auth_header: boolean; created_at: string; last_sent_at: string | null; last_status: string | null; signing_secret?: string;
}
export type ExceptionMatch = "sha256" | "signing_id" | "team_id" | "path_prefix";
export interface AlertException {
  id: string; rule_id: string; match_type: ExceptionMatch; value: string; group_id: string | null; reason: string;
  expires_at: string | null; created_by: string; created_at: string; hits: number; last_hit_at: string | null;
}

export interface RelatedAlert {
  id: string; device_id: string; rule_id: string; reported_severity: Severity; status: AlertStatus; summary: string; count: number;
  first_seen_at: string; last_seen_at: string; cloud_created_at: string; target_sha256: string | null; device_label?: string | null;
}
export interface RelatedAlerts { timeline: RelatedAlert[]; other_devices: RelatedAlert[]; devices_affected: number }

export interface KevCve { id: string; name: string; added: string; due: string }
export interface DeviceVulnerabilities {
  items: { product: string; bundle_id: string | null; version: string; cpe: string; checked_at: string | null; cves: KevCve[] | null; error: string | null }[];
  inventory_at: string | null; exposed: number;
}
export interface FleetVulnerability { product: string; version: string; cpe: string; device_count: number; device_ids: string[]; cves: KevCve[] }
