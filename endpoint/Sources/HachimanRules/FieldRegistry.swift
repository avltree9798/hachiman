/// Rule-addressable fields. Must equal rules/schema/fields.json; a test
/// enforces parity so the compiler and evaluator never disagree.
public enum FieldType: String, Sendable { case string, int, bool }

public enum FieldRegistry {
    public static let endpoint: [String: FieldType] = [
        "event_id": .string, "schema_version": .int, "platform": .string, "source": .string, "kind": .string,
        "device_id": .string, "boot_id": .string, "occurred_at": .string, "observed_at": .string,
        "process.instance_id": .string, "process.pid": .int, "process.pid_version": .int, "process.start_time": .string,
        "process.uid": .int, "process.executable_path": .string, "process.executable_basename": .string,
        "process.signing_id": .string, "process.team_id": .string, "process.signing_flags": .int,
        "process.is_platform_binary": .bool, "process.signature_status": .string, "process.cdhash": .string,
        "process.sha256": .string, "process.tool_family": .string, "process.is_newly_observed": .bool,
        "process.interpreter_family": .string, "process.args_text": .string, "context.working_directory": .string,
        "context.package_ancestry.tool_family": .string, "context.tool_attribution.agent": .string,
        "context.tool_attribution.confidence": .string, "context.mcp_server_identity": .string,
        "target.path": .string, "target.sha256": .string, "target.action": .string, "target.result": .string,
        "persistence.item_type": .string, "persistence.action": .string, "persistence.executable_path": .string,
        "persistence.executable_signature_status": .string, "persistence.url": .string,
        "security.xprotect.malware_identifier": .string, "security.xprotect.detected_path": .string,
        "security.xprotect.remediation_result": .string, "security.gatekeeper.path": .string,
        "security.tcc.service": .string, "security.tcc.right": .string, "security.tcc.identity": .string,
        "security.tcc.responsible_signing_id": .string, "url.hostname": .string, "url.ioc_match": .bool,
        "posture.os_version": .string, "posture.advisory_status": .string, "posture.jailbreak_signal_count": .int,
        "health.reason": .string, "health.status": .string,
        "network.verdict": .string, "network.remote_host": .string, "network.remote_address": .string, "network.remote_port": .int,
        "network.protocol": .string, "network.app": .string, "tamper.reason": .string,
    ]

    public static let digestLengths: [String: Int] = ["process.sha256": 64, "process.cdhash": 40, "target.sha256": 64]
    public static let iocFields: Set<String> = ["process.sha256", "process.cdhash", "target.sha256", "url.hostname"]
    public static let capabilities: Set<String> = [
        "process.exec", "process.fork", "process.exit", "process.hash_enrichment", "process.ancestry", "process.args", "file.create",
        "file.write", "file.open", "file.rename", "file.unlink", "persistence.btm", "security.xprotect", "security.gatekeeper",
        "security.tcc", "network.flow", "mobile.posture", "mobile.url_check", "health",
    ]
}
