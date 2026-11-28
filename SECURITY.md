# Security policy

Report vulnerabilities privately through GitHub Security Advisories on this repository. Don't open public issues for them. We aim to acknowledge reports within 3 business days.

In scope: the sensor extension, daemon, XPC surfaces, policy/update verification, the cloud Worker (auth, ingestion, RBAC), the dashboard and the rule compiler.

Known, documented limits (not vulnerabilities): root compromise defeats local tamper resistance. A compromised host can forge or suppress its own telemetry. Writes made *inside* a compromised, muted Hachiman process may be invisible for the muted file-event types. Post-exec hashing is not an atomic measurement of the executed bytes. See the threat model in SPEC §9 and `docs/architecture/`.

Never include real malware, credentials or private data in reports or fixtures.
