import type { HuntDetail, HuntRow, HuntType, ShellSessionInfo, GroupPolicy, PolicySettings, RuleInfo, ActionName, ActionRecord, Group, AlertDetailData, AlertStatus, AlertSummary, AuditEntry, Device, DeviceDetailData, Incident, Me, Overview, Page, PolicyRow, ContentListsOverview, AgentRelease, AgentUpdatesOverview, AlertException, ChannelKind, ExceptionMatch, NotificationChannel, RelatedAlerts, Severity, DeviceVulnerabilities, FleetVulnerability } from "./types";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public requestId?: string) {
    super(message);
  }
}

function id(value: string): string {
  if (!UUID.test(value)) throw new ApiError(400, "invalid_id", "invalid identifier");
  return value;
}

function query(params: Record<string, string | number | undefined | null>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
}

/** Typed same-origin client. Authentication is the Cloudflare Access session
 *  cookie handled by the browser; no token is ever read or stored by this code. */
export class ApiClient {
  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = { accept: "application/json" };
    if (method !== "GET") {
      headers["content-type"] = "application/json";
      headers["x-hachiman-csrf"] = "1";
    }
    const resp = await fetch(`/api/v1${path}`, {
      method, headers, credentials: "same-origin", cache: "no-store", redirect: "error",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await resp.text();
    let data: unknown = null;
    if (text) {
      try { data = JSON.parse(text); } catch { throw new ApiError(resp.status, "invalid_response", "server returned invalid JSON"); }
    }
    if (!resp.ok) {
      const e = (data as { error?: { code?: string; message?: string; request_id?: string } } | null)?.error;
      throw new ApiError(resp.status, e?.code ?? "http_error", e?.message ?? `request failed (${resp.status})`, e?.request_id);
    }
    return data as T;
  }

  me() { return this.request<Me>("GET", "/me"); }
  overview() { return this.request<Overview>("GET", "/overview"); }
  alerts(p: { status?: string; severity?: string; platform?: string; device_id?: string; group_id?: string; cursor?: string; limit?: number } = {}) {
    return this.request<Page<AlertSummary>>("GET", `/alerts${query(p)}`);
  }
  alert(alertId: string) { return Promise.resolve().then(() => this.request<AlertDetailData>("GET", `/alerts/${id(alertId)}`)); }
  patchAlert(alertId: string, body: { status: AlertStatus; reason?: string; expected_version: number }) {
    return Promise.resolve().then(() => this.request<{ id: string; status: AlertStatus; version: number }>("PATCH", `/alerts/${id(alertId)}`, body));
  }
  addNote(alertId: string, text: string) { return Promise.resolve().then(() => this.request("POST", `/alerts/${id(alertId)}/notes`, { text })); }
  devices(p: { status?: string; platform?: string; group_id?: string; cursor?: string } = {}) { return this.request<Page<Device>>("GET", `/devices${query(p)}`); }
  device(deviceId: string) { return Promise.resolve().then(() => this.request<DeviceDetailData>("GET", `/devices/${id(deviceId)}`)); }
  revokeDevice(deviceId: string) { return Promise.resolve().then(() => this.request("POST", `/devices/${id(deviceId)}/revoke`, {})); }
  createEnrolmentToken(label?: string) { return this.request<{ id: string; token: string; expires_at: string }>("POST", "/enrolment-tokens", label ? { label } : {}); }
  incidents(p: { status?: string; cursor?: string } = {}) { return this.request<Page<Incident>>("GET", `/incidents${query(p)}`); }
  incident(incidentId: string) { return Promise.resolve().then(() => this.request<Incident>("GET", `/incidents/${id(incidentId)}`)); }
  policies() { return this.request<{ scope: string; items: PolicyRow[] }>("GET", "/policies"); }
  groups() { return this.request<{ items: Group[] }>("GET", "/groups"); }
  createGroup(body: { name: string; description?: string }) { return this.request<Group>("POST", "/groups", body); }
  updateGroup(groupId: string, body: { name?: string; description?: string | null }) {
    return Promise.resolve().then(() => this.request<Group>("PATCH", `/groups/${id(groupId)}`, body));
  }
  deleteGroup(groupId: string) { return Promise.resolve().then(() => this.request("DELETE", `/groups/${id(groupId)}`)); }
  assignGroup(deviceId: string, groupId: string | null) {
    return Promise.resolve().then(() => this.request("PUT", `/devices/${id(deviceId)}/group`, { group_id: groupId === null ? null : id(groupId) }));
  }
  deviceActions(deviceId: string, cursor?: string) {
    return Promise.resolve().then(() => this.request<Page<ActionRecord>>("GET", `/devices/${id(deviceId)}/actions${query({ cursor })}`));
  }
  issueAction(deviceId: string, body: { action: ActionName; params: Record<string, unknown>; reason?: string }) {
    return Promise.resolve().then(() => this.request<ActionRecord>("POST", `/devices/${id(deviceId)}/actions`, body));
  }
  issueGroupAction(groupId: string, body: { action: ActionName; params: Record<string, unknown>; reason?: string }) {
    return Promise.resolve().then(() => this.request<{ issued: number; skipped_unsupported: number }>("POST", `/groups/${id(groupId)}/actions`, body));
  }
  cancelAction(actionId: string) { return Promise.resolve().then(() => this.request<ActionRecord>("POST", `/actions/${id(actionId)}/cancel`, {})); }
  rules() { return this.request<{ items: RuleInfo[] }>("GET", "/rules"); }
  groupPolicies() { return this.request<{ items: GroupPolicy[]; groups: { id: string; name: string }[] }>("GET", "/group-policies"); }
  saveGroupPolicy(scope: string, settings: PolicySettings, expectedVersion: number) {
    const s = scope === "default" ? scope : id(scope);
    return this.request<GroupPolicy>("PUT", `/group-policies/${s}`, { settings, expected_version: expectedVersion });
  }
  openShell(deviceId: string, reason: string) {
    return Promise.resolve().then(() => this.request<ShellSessionInfo>("POST", `/devices/${id(deviceId)}/shell-sessions`, { reason }));
  }
  shellOutput(sessionId: string, after: number, wait: number) {
    return Promise.resolve().then(() => this.request<{ items: { seq: number; kind: string; data: string }[]; status: ShellSessionInfo["status"]; close_reason: string | null }>(
      "GET", `/shell-sessions/${id(sessionId)}/output${query({ after, wait })}`));
  }
  shellInput(sessionId: string, body: { kind: "data"; data: string } | { kind: "resize"; cols: number; rows: number }) {
    return Promise.resolve().then(() => this.request<{ seq: number }>("POST", `/shell-sessions/${id(sessionId)}/input`, body));
  }
  closeShell(sessionId: string) { return Promise.resolve().then(() => this.request<ShellSessionInfo>("POST", `/shell-sessions/${id(sessionId)}/close`, {})); }
  shellTranscript(sessionId: string) {
    return Promise.resolve().then(() => this.request<{ items: { direction: "in" | "out"; seq: number; kind: string; data: string; at: string }[] }>(
      "GET", `/shell-sessions/${id(sessionId)}/transcript`));
  }
  hunts() { return this.request<Page<HuntRow>>("GET", "/hunts"); }
  hunt(huntId: string) { return Promise.resolve().then(() => this.request<HuntDetail>("GET", `/hunts/${id(huntId)}`)); }
  startHunt(body: { type: HuntType; value: string; group_id?: string }) {
    return this.request<HuntRow & { skipped_unsupported: number; skipped_over_limit: number }>("POST", "/hunts", body);
  }
  contentLists() { return this.request<ContentListsOverview>("GET", "/content-lists"); }
  createContentList(body: { size: number; chunk_count: number; rule_count: number }) {
    return this.request<{ id: string; version: number; chunk_bytes: number }>("POST", "/content-lists/adblock", body);
  }
  putContentChunk(listId: string, idx: number, data: string) {
    return Promise.resolve().then(() => this.request<{ idx: number; sha256: string }>("PUT", `/content-lists/${id(listId)}/chunks/${Math.trunc(idx)}`, { data }));
  }
  publishContentList(listId: string) {
    return Promise.resolve().then(() => this.request<{ id: string; version: number; published_at: string }>("POST", `/content-lists/${id(listId)}/publish`, {}));
  }
  scanDevice(deviceId: string) {
    return Promise.resolve().then(() => this.request<{ result: string; apns_status: number }>("POST", `/devices/${id(deviceId)}/scan`, {}));
  }
  scanFleet(groupId?: string) {
    return this.request<{ sent: number; failed: number; skipped_recent: number; over_limit: boolean }>("POST", "/scans", groupId ? { group_id: id(groupId) } : {});
  }
  agentReleases() { return this.request<AgentUpdatesOverview>("GET", "/agent-releases"); }
  registerAgentRelease(version: string) {
    return this.request<AgentRelease>("POST", "/agent-releases", { version });
  }
  deployAgentRelease(version: string, target: { group_id?: string; device_id?: string } = {}) {
    if (!/^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(version)) return Promise.reject(new ApiError(400, "invalid_version", "invalid version"));
    return this.request<{ issued: number; up_to_date: number; over_limit: boolean }>("POST", `/agent-releases/${version}/deploy`, target);
  }
  setAgentUpdates(body: { auto_update: boolean; target_version: string | null }) {
    return this.request<{ auto_update: boolean; target_version: string | null }>("PUT", "/agent-updates/config", body);
  }
  channels() { return this.request<{ items: NotificationChannel[] }>("GET", "/notification-channels"); }
  createChannel(body: { name: string; kind: ChannelKind; url: string; min_severity: Severity; include_evidence?: boolean; auth_header?: string }) {
    return this.request<NotificationChannel>("POST", "/notification-channels", body);
  }
  updateChannel(channelId: string, body: { enabled?: boolean; min_severity?: Severity }) {
    return Promise.resolve().then(() => this.request<NotificationChannel>("PATCH", `/notification-channels/${id(channelId)}`, body));
  }
  deleteChannel(channelId: string) { return Promise.resolve().then(() => this.request("DELETE", `/notification-channels/${id(channelId)}`)); }
  testChannel(channelId: string) {
    return Promise.resolve().then(() => this.request<{ result: string }>("POST", `/notification-channels/${id(channelId)}/test`, {}));
  }
  exceptions() { return this.request<{ items: AlertException[] }>("GET", "/alert-exceptions"); }
  createException(body: { rule_id: string; match_type: ExceptionMatch; value: string; reason: string; group_id?: string; expires_at?: string }) {
    return this.request<AlertException>("POST", "/alert-exceptions", body);
  }
  deleteException(exceptionId: string) { return Promise.resolve().then(() => this.request("DELETE", `/alert-exceptions/${id(exceptionId)}`)); }
  relatedAlerts(alertId: string) { return Promise.resolve().then(() => this.request<RelatedAlerts>("GET", `/alerts/${id(alertId)}/related`)); }
  malwareStatus() { return this.request<{ hash_count: number; last_success_at: string | null; last_error: string | null; configured: boolean }>("GET", "/malware-hashes/status"); }
  deviceVulnerabilities(deviceId: string) {
    return Promise.resolve().then(() => this.request<DeviceVulnerabilities>("GET", `/devices/${id(deviceId)}/vulnerabilities`));
  }
  fleetVulnerabilities() { return this.request<{ items: FleetVulnerability[] }>("GET", "/vulnerabilities"); }
  audit(cursor?: string) { return this.request<Page<AuditEntry>>("GET", `/audit${query({ cursor })}`); }
}

export const api = new ApiClient();
