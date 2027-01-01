# Security foundation: milestone 1

> Milestone 2 extends this design with [Google Workspace SSO, school approvals and browser sessions](google-workspace-sso.md). This document describes the Phase 1 baseline; the SSO guide supersedes its local-only identity assumptions.

## Trust boundaries

The **school** is the tenant boundary in this milestone, not a district or MSP account. Each local user belongs to exactly one school. The authentication dependency verifies the bearer token and loads the active user and current permissions from the database. Callers cannot select their tenant by changing a request field.

| Actor | Authority |
|---|---|
| Trusted backend operator | Offline CLI only: create schools and initial administrators, issue/revoke school API keys |
| School administrator | Own-school devices, alerts, technician provisioning/deactivation, audit history and offline sweep |
| School technician | Own-school devices and alerts; no account provisioning, audit listing or connector management |
| Telemetry adapter | Submit events using a high-entropy key bound to one school; no user API access |
| Google service account | Read-only inventory of explicitly configured legacy Google customer; disabled for every other school |

There is no cross-school platform administrator exposed by the API. District/MSP memberships and distinct auditor roles are future work. Treat the operator environment as highly privileged.

## User authentication flow

1. Operator creates a school and administrator via the CLI.
2. The administrator creates a technician using `POST /auth/register` (school ID must match; administrator flag must be false).
3. `POST /auth/login` uses OAuth2 password form fields `username` (email) and `password` rather than URL parameters. The server verifies bcrypt hashes.
4. The server returns a short-lived signed JWT (30 minutes by default). The token includes issuer, audience, subject, issue time, expiry; it is not encrypted. No password, tenant ID or permission is embedded.
5. Protected endpoints validate the required claims, signature and user active state. Current database tenant and role determine access.
6. A school administrator can deactivate a technician via `POST /users/{user_id}/deactivate`; existing tokens fail on subsequent requests.
7. Missing/invalid credentials return 401, insufficient permission 403, and out-of-tenant object lookups 404.

Use HTTPS, avoid query-string credentials, and keep authorization headers, request bodies and token responses out of logs. Login responses are marked no-store. The future web frontend should use a reviewed browser-session design; no frontend or token storage is implemented here.

## Secrets and setup

- `JWT_SECRET` is required and must be at least 32 characters. Use a cryptographically random secret (e.g. 32 bytes encoded as hex). Never commit it.
- `JWT_EXP_MINUTES` defaults to 30 (allowed range 1–60).
- `JWT_ISSUER`, `JWT_AUDIENCE` define this API's local token trust boundary.
- `DATABASE_URL` selects the database; configure a persistent, appropriately access-controlled database for real deployments.
- Keep secrets in the deployment's secret manager/environment, not source files.
- The CLI prompts for passwords; bcrypt requires 12 characters minimum and no more than 72 UTF-8 bytes. Add password recovery and rate limiting in the next milestone.

## Telemetry and connector authentication

Use the trusted operator CLI:

```sh
python -m app.provision issue-key --school-id 1 --label firewall
python -m app.provision revoke-key --school-id 1 --key-id 1
```

The generated raw key is displayed once; copy it into a secret store (never save terminal output). Only a SHA-256 digest of the randomly generated key is stored. Clients send the raw value in the `X-API-Key` header, not a JSON body. The JSON payload still contains school_id, device, user and event. Credentials are validated against the school and active flag. Serial, asset tag, MAC and IP correlation all include school scoping. Ambiguous correlations do not select a device.

For Google, the existing global credential is **disabled by default**. A trusted operator must explicitly configure `GOOGLE_SCHOOL_ID`, `GOOGLE_CUSTOMER_ID`, `GOOGLE_SA_JSON_PATH` and `GOOGLE_DELEGATED_ADMIN`. The endpoint only syncs that school using the server-selected customer. Do not use these settings for multiple customers; per-tenant connection configuration and credential isolation are planned.

For the standalone SonicWall HTTP parser, configure a random `SYSLOG_INGEST_TOKEN` (at least 32 characters) and fixed `CUSTOMER_ID`. Send the token in the `X-API-Key` header. It normalizes data and returns events; forwarding to Asset Guardian is not yet implemented. Restrict network access to collectors.

## Audit trail

`GET /audit?limit=100&before_id=...` is admin-only and school-scoped, ordered newest ID first. Audit rows contain school, actor (null for operator actions), action, resource ID, selected metadata and timestamp. Creation, updates, offline transitions, Chromebook syncs, alert acknowledgement, technician provisioning/deactivation, successful login and operator provisioning/key actions are recorded. Asset tag/status changes include selected before/after values; assignment changes log the changed field without copying the assignment identity. Device and account mutations record their audit row in the same database transaction.

No audit mutation API is exposed. This is **not tamper-proof**: database operators can modify records. Before production, add off-host immutable retention, failure/denial auditing, verified operator identity, export, retention and review policies, and access monitoring. Telemetry may contain student-associated information; do not ingest real student data before privacy, security and retention controls are reviewed.

## Breaking changes and safe database transition

**Do not point this branch at a populated legacy database.** The previous model did not contain the required school membership and other fields. Schema changes and API contract changes are intentional. Startup detects missing schema columns and fails closed rather than silently treating old records as compatible; this is a guard, not a migration tool.

- Back up the existing database and verify restore.
- Inventory actual tables, account/school assignments and device/alert relationships. Do not infer memberships.
- Create a reviewed Alembic migration with explicit tenant backfill and constraints, test it on a restored copy, then approve deployment.
- Reissue all legacy plaintext keys and retire old tokens. Existing tokens lacking the new claims fail validation.
- Reconfigure login clients to form fields and ingestion clients to the key header. Public school creation is replaced by the operator CLI.
- Do not expose the branch to real users until migration, staging and security review pass.

## Validation

Integration tests use two synthetic schools, temporary SQLite and mocked Google sync. They exercise authentication, scopes, role checks, cross-tenant denial, disabled users, key revocation and fallback correlation, audit access, alert and offline-sweep isolation, and the standalone parser. They do not exercise live Google, real school data, PostgreSQL or deployment infrastructure.

## Next milestones

1. **Identity:** Google Workspace OIDC and server-side sessions, school approvals and logout/revocation are implemented in milestone 2, pending live acceptance testing. Microsoft Entra ID, verified MFA policy, account recovery, lifecycle automation and rate limiting remain follow-on work.
2. **Tenancy:** districts, schools, MSP organizations and explicit memberships; least-privilege roles (platform operator, district admin, school admin, technician, auditor) and authorization tests for every resource.
3. **Auditability:** immutable off-host audit export, security-event monitoring, retention settings, reports, asset lifecycle tracking and evidence exports.
4. **Launch readiness:** migration and backup/restore, secret management, TLS/reverse proxy, dependency review, production database testing, privacy/contract review and independent security validation.
