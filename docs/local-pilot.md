# Dedicated local security pilot

This is an isolated **local-only** environment for K-12 Asset Guardian. It is separate from Google Workspace, school networks, customer databases and the production deployment. It does not require Docker, a domain registration, a cloud account or a paid service. No real school, student or staff information should be added.

## What is seeded

- Pilot North Academy and Pilot South Academy (fictional)
- Two administrators and two technicians, one of each per school
- Six synthetic devices per school (12 total), two synthetic alerts per school (4 total), and audit records
- Random, unique demo passwords and signing secret created locally on first initialization
- Local console: school-scoped inventory, open alerts, audit access, one-click cross-school read probe and memory-only demo JWT login

Google Workspace OAuth, live Google inventory sync and email delivery are intentionally disabled. The launcher overrides database, JWT, OAuth and connector settings rather than trusting inherited deployment variables. It binds only to 127.0.0.1, port 8765. The entire .guardian-pilot directory is ignored by Git. On POSIX, its directory and secret file have restricted permissions; on Windows keep the folder under your own local account and do not place it in a shared or synchronized directory. Do not publish the sandbox server, use a tunnel, forward its port or use the synthetic accounts in production.

## Windows PowerShell quick start (recommended for this pilot)

Install Python 3.12 and Git if not already installed. Open PowerShell in the folder where you want your project. If you have not already cloned the repository:

```powershell
git clone --branch security/local-pilot-environment https://github.com/smutim/K-12-asset-guardian.git
cd K-12-asset-guardian
```

If you already have the repo, commit/stash your own edits first, then fetch and switch to the review branch rather than overwriting local changes:

```powershell
git fetch origin
git switch security/local-pilot-environment
```

Create an isolated Python environment and initialize the local pilot from the repository root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
.\.venv\Scripts\python.exe scripts\pilot.py init
.\.venv\Scripts\python.exe scripts\pilot.py credentials
.\.venv\Scripts\python.exe scripts\pilot.py serve
```

Keep the last terminal running. Open this address in a local browser: **http://localhost:8765/__pilot**. The API explorer is **http://localhost:8765/docs** (the Swagger interface may need access to its usual external static asset CDN; the pilot console does not). The credentials command prints only locally generated demo account passwords. Do not copy passwords, signing secrets or the pilot configuration into GitHub or chat.

In another PowerShell window in the same repository directory:

```powershell
.\.venv\Scripts\python.exe scripts\pilot.py smoke
```

To stop the server, press Ctrl+C in the terminal that started it.

## macOS / Linux

From the review branch checked out in the repository root:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements-dev.txt
.venv/bin/python scripts/pilot.py init
.venv/bin/python scripts/pilot.py credentials
.venv/bin/python scripts/pilot.py serve
```

Run smoke checks in a second terminal:

```sh
.venv/bin/python scripts/pilot.py smoke
```

## Demo account matrix

| Account | School | Role |
|---|---|---|
| north-admin@example.org | Pilot North Academy | Administrator |
| north-tech@example.org | Pilot North Academy | Technician |
| south-admin@example.org | Pilot South Academy | Administrator |
| south-tech@example.org | Pilot South Academy | Technician |

All email addresses are synthetic. The passwords are generated for your local instance; each user has a different one. Re-running init preserves existing data/secrets and never silently reseeds.

## Browser acceptance checklist

1. Open the console; confirm the local sandbox banner and disabled integration statuses.
2. Select north-admin@example.org; enter its generated local password. Confirm 6 North devices, 3 online devices, and 2 open alerts on a fresh dataset. The audit list should include the successful login.
3. Click Run access check. Expected: PASS, HTTP 404 for a South-school device.
4. Clear the local session; select north-tech@example.org. School data is still North only, and audit history is administrator-only.
5. Repeat with the South accounts; only South assets/alerts should be displayed.
6. Try an incorrect password; expect a generic rejection. Refreshing the page discards the in-memory token. On a small viewport verify controls and tables remain navigable.
7. Run the smoke command; it checks unauthenticated access rejection, the instance identity, disabled Google sign-in, both school boundaries, cross-tenant read/write denial and audit role restrictions for all four accounts.

The console keeps its local bearer JWT in JS memory, not localStorage or an authentication cookie. **Clear local session** discards that browser copy; the Phase 1 bearer JWT itself expires after 30 minutes and is not individually revocable. This is a test harness, not the production UI or session design. Real Google SSO has separate server-side logout/revocation.

## Repeatable verification

The full backend suite runs against a disposable test database:

```sh
cd backend
python -m pytest -q
```

Optional console JavaScript logic smoke test (Node.js 18+; from the repo root while the pilot server runs):

```sh
node scripts/pilot_console_smoke.mjs
```

That harness uses a simulated DOM with real local HTTP requests. It tests login, school display, denied cross-school access, role-based audit and token clearing, but does not render or visually inspect the page. The browser acceptance checklist is still required.

The launcher checks the pilot instance marker before the HTTP smoke script sends generated credentials. It does not start or stop any external service. Smoke runs create successful-login audit entries in the synthetic dataset but do not create or edit devices. The baseline dataset counts may change during later manual testing.

## Preserve or reset

The database and local secrets are both in .guardian-pilot/. The launcher rejects symlinked locations and refuses an incomplete installation rather than overwriting data. To start fresh, stop the server and move the entire directory to a **new private backup location outside Git**; then run init again. Do not separate the database from its configuration. Do not commit, publish or sync either file. If local passwords are no longer needed, securely dispose of the backup according to your operating system's capabilities.

## Google Workspace later

Do not configure a real Google account in this launcher. When ready, establish a separate authorized managed identity test domain and non-production OAuth client, then use a distinct live-identity pilot deployment and database with the [Google Workspace SSO guide](google-workspace-sso.md). Do not use an employer or client-school domain without express authorization. Google's actual live sign-in, domain ownership, consent, MFA and offboarding still require end-to-end validation; the current automated tests mock Google HTTPS responses.

## Validation recorded in the implementation

- 46 backend tests passed locally, including Google SSO security tests and two additional local-environment checks.
- 40 real loopback HTTP status checks passed across four accounts; data membership and school-scoped audit results checked.
- Console JavaScript syntax and logic smoke passed against real local HTTP endpoints.
- Rendered browser QA could not be executed in the development sandbox because its Chromium binary was unavailable. The user-run browser acceptance checklist remains open.
- No external Google project, domain, account, cloud infrastructure or live school connection was created.
