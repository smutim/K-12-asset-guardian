# Google Workspace SSO — milestone 2

## Status and boundaries

This change is staged on the Phase 1 security-foundation branch and is not deployed. Google Workspace sign-in uses a **separate OAuth Web application**; do not use the Chromebook inventory service account, delegated administrator credential, or API keys for human login.

The application accepts an approved school's verified Workspace identity only. A shared district domain alone never grants access to all schools. The trusted operator must approve a specific local user and school. A role is obtained from the existing local account, never from Google claims.

The sign-in page is at `/auth/google/sign-in`. Successful sign-in leads to the same-origin account page and the browser session works with existing protected asset, alert, and audit APIs. A full asset dashboard is a separate milestone.

## Google Cloud configuration (pilot)

1. Open [Google Auth Platform](https://console.cloud.google.com/auth/overview) and create or select a **dedicated non-production Google Cloud project**.
2. In **Branding**, configure the app name (K-12 Asset Guardian), appropriate support contact and deployment information.
3. In **Audience**, choose External for a multi-organization SaaS pilot. Configure testing and add approved pilot account(s) if required. Internal is appropriate only if the project belongs to the single Workspace organization that will use it; Personal mode cannot serve other users.
4. In **Clients**, create an OAuth client of type **Web application**. Give it a descriptive pilot name. In Authorized redirect URIs, add exactly one of these, matching the intended environment:
   - Local development: `http://localhost:8000/auth/google/callback`
   - Staging: `https://<your-owned-staging-host>/auth/google/callback`
5. Use the server-side OpenID Connect scopes `openid email` only. No Drive, Gmail, Directory, or delegated administrator scopes are needed for sign-in. This implementation does not use the JavaScript login SDK or ask for offline access.
6. Store the generated OAuth client ID and client secret in a deployment secret manager. Do not paste secrets into chat, GitHub, URLs, command-line arguments or images. Do not publish a production OAuth client until Google's current branding, consent, policy and verification requirements for that application are satisfied.

Google documentation:
- [OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect)
- [OAuth web application credentials](https://developers.google.com/workspace/guides/create-credentials)
- [Google Auth Platform audience](https://support.google.com/cloud/answer/15544987)
- [OAuth production readiness](https://developers.google.com/identity/protocols/oauth2/production-readiness/policy-compliance)

## Run a local pilot (disposable development database)

Keep the Phase 1 database/migration warning in effect. Use a **new database** for a development pilot. A reviewed production migration, backup and staging rehearsal remain mandatory before using real legacy data.

From `backend`, install `requirements-dev.txt` in a virtual environment and configure environment variables. Use the same loopback hostname as the registered redirect:

```sh
export ENVIRONMENT=development
export DATABASE_URL=sqlite:///./guardian-sso-dev.db
export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export GOOGLE_OAUTH_CLIENT_ID='your-pilot-web-client-id.apps.googleusercontent.com'
read -r -s -p 'Google OAuth client secret: ' GOOGLE_OAUTH_CLIENT_SECRET; echo
export GOOGLE_OAUTH_CLIENT_SECRET
export GOOGLE_OAUTH_REDIRECT_URI='http://localhost:8000/auth/google/callback'
```

Use a stable securely generated signing secret across restarts. Configure secret injection rather than a shell prompt in staging/production. All three OAuth variables must be provided together. HTTPS is mandatory outside loopback development/test environments; the redirect URI must end in `/auth/google/callback`. No request can override it.

Create a new test school and initial local administrator. The CLI prompts for a password. Replace the demonstration domain and email with your authorized pilot Workspace domain/account; do not use student identities for testing:

```sh
python -m app.provision school --name 'Pilot School' --email 'admin@school.example'
# Use the school ID returned above; 1 below is an illustration.
python -m app.provision google-configure --school-id 1 --domain school.example --allow-local-passwords
python -m app.provision google-approve --school-id 1 --email 'admin@school.example'
python -m app.provision google-approve --school-id 1 --email 'technician@school.example'
uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log
```

Open `http://localhost:8000/auth/google/sign-in` in a browser, enter the school ID and continue. Sign in using the approved school-managed Google identity. Confirm the account page, correct school and role. Then confirm a second, unapproved identity is rejected. Test logout and offboarding before enforcing SSO.

After testing the approved admin account, enable the stronger policy:

```sh
python -m app.provision google-configure --school-id 1 --domain school.example
```

This defaults to SSO required; local passwords and previously issued local bearer JWTs no longer work for that school (including admins). Reconfiguration removes existing browser sessions and pending sign-ins, so sign in again. The operator CLI remains an offline recovery path. Use `--allow-local-passwords` only for an explicit, approved, temporary exception; it permits the previous local login path and does not guarantee MFA. Never leave it on for production SSO-required schools.

### Identity approval and lifecycle

- `google-approve` approves an existing active user in the specified school or creates a new local account with an inaccessible random password. Add `--admin` only for an explicitly approved NEW school administrator; it will not elevate existing technicians.
- `--subject` optionally pre-binds the exact stable **Google OIDC sub** obtained through a trusted verification process. Never assume an unrelated identifier is equivalent to sub. For privileged production accounts, prefer verified pre-binding. Otherwise the initial successful verified email/domain binds the subject; later sign-ins must match the same subject. The approval pins the local email, domain and school.
- Verify domain ownership/customer authorization and verify the intended user's current email assignment before approval (especially for recycled Workspace addresses). No just-in-time access, cross-school enrollment, email-only role assignment or silent subject reassignment.
- `python -m app.provision google-revoke --school-id 1 --user-id 2` disables that identity and deletes browser sessions. The example IDs must be replaced. Local operator deactivation remains necessary for any other permitted login method.
- `google-configure ... --disable` disables SSO and revokes pending and existing school sessions. It **does not** silently re-enable local passwords.
- Domain changes with existing approvals are rejected pending a reviewed migration. Account reassignment, role escalation, domain migration and recovery require a separately reviewed operational process.

## Authentication request flow

1. The user selects their assigned school. The server reads operator-managed Google SSO configuration and creates a short-lived, single-use transaction with random state, random browser binding, nonce and PKCE verifier. The OAuth authorization request uses S256 and the school's hosted-domain hint.
2. Google signs the user in and redirects an authorization code and state to the registered backend callback. The backend validates the browser-binding cookie and consumes its state in the database **before** exchanging the code. Tampered, expired, missing or replayed state fails closed.
3. Backend exchanges the code at Google's fixed HTTPS endpoint with its OAuth client secret and PKCE verifier. The Google Auth library verifies the ID token cryptographically against Google's public keys, issuer, audience and time claims; the application additionally checks the exact nonce, audience, authorized party (if present), verified email, hosted-domain claim and subject. The request's hosted-domain hint is not relied on for authorization.
4. The application checks the explicitly approved active local account, its tenant, configured domain and stable subject. Google cannot assign roles or choose another school.
5. The app creates an opaque 60-minute browser session by default (configurable using GOOGLE_SESSION_MINUTES, within 5–480 minutes). Only the digest of its secret is stored. Google OAuth ID/access/refresh tokens are not stored or sent to the frontend. There is no application JWT in callback URLs or browser storage.
6. The browser gets a host-only HttpOnly, SameSite=Lax cookie, Secure and prefixed with __Host- for HTTPS. A new sign-in rotates the previous browser session. Protected APIs read current account permissions, school configuration and approval from the database on each request.
7. Cookie-authenticated mutations require the exact configured Origin and a session-bound CSRF token in X-CSRF-Token. GET /auth/session returns the user, expiration and CSRF token (no-store); a same-origin client keeps the CSRF token in memory. Logout accepts a same-origin POST with the token and deletes the server session. Explicit bearer headers do not fall back to cookie authentication.
8. Session expiry, Asset Guardian account deactivation, identity approval revocation or SSO configuration changes cause access to fail. Logout does not sign the user out of their overall Google account.

## Endpoint map

| Method / endpoint | Purpose |
|---|---|
| GET /auth/google/sign-in | Minimal browser login page |
| GET /auth/google/start?school_id=... | Start school-scoped OIDC flow |
| GET /auth/google/callback | Validate one-time transaction; code exchange |
| GET /auth/google/account | Signed-in confirmation with logout form |
| GET /auth/session | Session profile and CSRF token for same-origin frontend |
| POST /auth/google/logout | Server-side browser session revocation |
| GET /me | Current user via valid permitted local JWT or approved browser session |

## Security, operations and deployment gates

- Enforce Google Workspace 2-Step Verification or the customer's identity provider MFA policy in administration settings. Asset Guardian does **not** independently attest MFA for each Google session and does not force Google's reauthentication on every login.
- Workspace offboarding must include immediate **local approval revocation/deactivation**. App sessions are not continuously checked with Google; they expire at the configured lifetime and may otherwise remain valid after upstream deactivation.
- App audit records capture operator configuration/approval/revocation, first subject binding, successful sign-in/sign-out and generic callback denial categories after a valid transaction is consumed. No email, Google tokens, authorization code, state, CSRF or raw session secret is copied into these audit details. Unbound or invalid callbacks do not generate a school audit entry. Existing audit storage is not immutable.
- Short-lived OAuth verifiers/nonces and session digests are in access-controlled database tables; expired rows are removed opportunistically on login start. Add a scheduled expiry cleanup and rate limiting at the gateway before production; protect database, backups, secrets and all application traffic. The Docker command disables Uvicorn access logs to avoid recording callback query parameters. Configure proxy/APM/error reporting to redact authorization headers, cookies, request bodies and callback queries, while maintaining redacted request/security telemetry.
- Use a persistent shared SQL database across app replicas, TLS, trusted hosting/proxy configuration and correct forwarded/origin behavior. No cross-origin frontend is supported yet. Test HTTPS cookies and same-origin browser writes for the actual deployment.
- This milestone adds four tables only; no existing user table is overwritten. Phase 1 legacy schema issues still require an approved migration. Do not deploy on populated data by relying on auto-create. Prepare and test Alembic migrations on a staging copy and verify backup restore.
- Tests run with synthetic identities and mocked Google network responses, including a real cryptographic verifier exercised with a synthetic RSA key. No actual Workspace tenant, live MFA, consent screen, PostgreSQL deployment, Google Cloud credentials or browser OAuth round trip has been validated.
- Complete a real two-school acceptance test, independent authorization review, dependency/security scanning, migration and privacy review before customer use.

