# K-12 Asset Guardian

A school technology asset-management and security telemetry platform for K-12 IT teams, districts and managed service providers.

## Product direction

- **Secure school isolation:** authenticated staff access only their assigned school's assets and alerts.
- **Centralized identity (roadmap):** school-managed Google Workspace and Microsoft Entra ID sign-in with MFA enforced at the identity provider.
- **Auditable operations:** school administrators can review recorded asset changes, user provisioning and key lifecycle events.

This branch establishes the first security foundation, not a production certification. See [security architecture and deployment notes](docs/security-foundation.md) for supported behavior, setup, breaking changes, limitations and next milestones.

## Quick start (fresh local development database only)

From the repository root:

```sh
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export DATABASE_URL=sqlite:///./guardian-dev.db
python -m app.provision school --name "Demo School" --email admin@example.org
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The provisioning command prompts for a password; it does not accept passwords on the command line. Visit http://127.0.0.1:8000/docs and authorize with the demo administrator email and password.

Keep the signing key stable across restarts for the same environment; store it securely. Never use demo credentials or the local development server for production.

Run tests from `backend`:

```sh
python -m pytest -q
```

Tests create a disposable SQLite database, never the configured deployment database.
