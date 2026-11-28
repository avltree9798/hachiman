# ADR-0005: Cloud identity: Access/OIDC for humans, opaque scoped credentials for devices

Status: accepted. Requirements: REQ-CLD-011..013.

Humans: RS256 JWT verification (issuer, audience, exp/nbf, signature against JWKS,
≥2048-bit keys). It fails closed, refreshes for rotation at a rate-limited pace,
and never trusts identity headers. RBAC is checked per route. There is no open
signup; only the configured bootstrap subject is auto-provisioned. Cookie-borne
mutations need a custom CSRF header plus Origin/Sec-Fetch-Site checks.

Devices: single-use 256-bit enrolment tokens with a 10-minute TTL, guarded
against concurrent replay by a consumption-row PRIMARY KEY in the same atomic
batch. Device credentials are 256-bit, stored hashed, expire after 90 days,
rotate with a 1-hour overlap and revoke immediately. Device identity always
comes from the credential.
