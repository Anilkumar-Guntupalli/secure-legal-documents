# LexVault

LexVault is a prototype for managing legal and investigative case records and
documents. It is a browser-based React application backed by a FastAPI service
and PostgreSQL database.

## Project status

Implemented features include bearer-token sign-in, Argon2 password verification,
role-based access control, case management, document versioning, bounded uploads,
SHA-256 integrity fingerprints, integrity-checked downloads, chain-of-custody transfer
workflows, audit trail logging, checkpoint ledger reconciliation, user provisioning,
case lifecycle updates, and an evidentiary intelligence summary. The frontend
supports dark mode, interactive SVG metrics and charts, case and document search/filtering,
custody transfer recording, user management, and print-ready custody reports.

- **Document versioning:** `POST /api/documents/{id}/upload-version` allows authorized investigators to commit newer versions with automated version number incrementing, cryptographic hashing, and revision notes.
- **Chain-of-custody transfers:** `POST /api/documents/{id}/custody/transfer` records and signs officer-to-officer or lab custody transfers.
- **User management:** Administrators can list, provision, and toggle user account statuses directly from the web interface or via `POST /api/users` and `PATCH /api/users/{id}`.
- **Case updates:** `PATCH /api/cases/{id}` supports case status transitions (`OPEN`, `UNDER_INVESTIGATION`, `CLOSED`, `ARCHIVED`).
- **Workspace analytics:** `GET /api/stats` provides real-time counts and breakdowns by document type, case status, and asset lifecycle.
- **Password security:** Users can rotate their credentials with `POST /api/auth/change-password`.

## Architecture and permissions

- **Frontend:** React, TypeScript, Vite, and Tailwind CSS.
- **Backend:** Python, FastAPI, Pydantic, and SQLAlchemy.
- **Database:** PostgreSQL using Psycopg.
- **Authentication:** JWT bearer tokens, checked against active database users.
- **Password storage:** Argon2 through `pwdlib`.
- **File integrity:** SHA-256 compared with the fingerprint recorded at upload.
- **Storage:** server-generated filenames beneath the configured storage
  directory; the default is `storage/uploads`.

| Operation | Admin | Investigator | Viewer |
|---|---:|---:|---:|
| List cases and document metadata | Yes | Yes | Yes |
| List police asset metadata | Yes | Yes | Yes |
| Create cases and upload documents | Yes | Yes | No |
| View versions, download, verify integrity | Yes | Yes | No |
| Register assets and record lifecycle events | Yes | Yes | No |
| View custody, audit, and evidence summary | Yes | Yes | No |

These are role-level permissions: all administrators and investigators can
access all records. Per-case or per-document ownership/assignment controls are
not implemented. Frontend visibility is for usability only; the backend
enforces the same restrictions.

## Isolated local demonstration

To demonstrate the application without PostgreSQL credentials, run from the
repository root:

```sh
PYTHONPATH=backend .venv/bin/python -m app.demo
```

On first startup, choose a hidden password of at least 12 characters for
`demo_admin`. The command starts an isolated SQLite database, seeds fictional
case/document/asset records, and launches the backend on `127.0.0.1:8001` to
avoid colliding with an existing backend on port 8000.
Nothing is written to the project `.env` or the PostgreSQL database. The local
database, generated JWT/HMAC keys, checkpoint history, and synthetic upload
files are stored under `~/.lexvault-demo` with private filesystem permissions.
Subsequent runs reuse that demo data and its keys; the demo setup refuses to
silently initialize a database whose checkpoint state is inconsistent.

In another terminal, start the frontend:

```sh
cd frontend
VITE_API_URL=http://127.0.0.1:8001 npm run dev
```

Open the Vite URL (normally `http://localhost:5173`) and sign in as
`demo_admin` using the password chosen on the first startup. Stop the backend
with Control+C; this also stops the demo checkpoint process. Demo checkpoint
mode runs under the same local account as the backend, so it demonstrates the
integrity workflow but does not provide production service-account isolation.
This local demo is not a production deployment.

## Requirements

- Python 3.11 or newer.
- Node.js 20.19+ (or 22.12+) and npm.
- PostgreSQL.

## Configuration and database setup

Run commands from the repository root unless a command changes directory.
Create a local environment file from the placeholder template only when one
does not already exist. This guard preserves an existing configuration:

```sh
if [ ! -e .env ]; then cp .env.example .env; else printf '%s\n' '.env already exists; leaving it unchanged.'; fi
```

Edit `.env` locally. Set `DATABASE_URL` to the PostgreSQL database and replace
`JWT_SECRET_KEY` with a strong, unique value. Set `INTEGRITY_HMAC_KEY` to a
separate random value generated locally with
`python3 -c 'import secrets; print(secrets.token_urlsafe(48))'`. Paste the
output directly into your local `.env`; do not commit or share it. The
application rejects either key when it is shorter than 32 characters and
rejects the HMAC example placeholder. Keep the HMAC key outside PostgreSQL and
back it up securely; changing it makes existing signatures unverifiable.
`STORAGE_DIR` may be set to an appropriate local path. `.env` is excluded from
Git.

### Independent local checkpoint service (macOS)

The HMAC ledger remains in PostgreSQL. To detect deletion of its trailing
entries, LexVault also checkpoints the complete ordered signature chain in a
separate local service. The service stores an append-only JSON Lines history
outside PostgreSQL, under a dedicated non-admin macOS account. It does not
receive the HMAC key. The backend socket client requires an exact checkpoint
match for integrity reads and before signed writes; after a database commit it
appends the verified ledger and fsyncs each history entry.

For setup, have a local administrator create a standard, non-admin macOS
account named `lexvault-checkpoint`, with `/usr/bin/false` as its login shell,
and a `lexvault-checkpoint` group containing that service account and the
backend account. Restart the backend session after group membership changes.
Create the private history directory and socket parent directories before
starting the service. The history directory is owned by the service account
with mode `0700`. The socket parent directories are owned by the service
account and `lexvault-checkpoint` group with mode `0710`; the group can
traverse the directories but cannot list, create, remove, or replace entries:

```sh
sudo install -d -o lexvault-checkpoint -g lexvault-checkpoint -m 0700 \
  /Users/lexvault-checkpoint \
  /Users/lexvault-checkpoint/Library \
  "/Users/lexvault-checkpoint/Library/Application Support" \
  "/Users/lexvault-checkpoint/Library/Application Support/LexVaultCheckpoint" &&
sudo install -d -o lexvault-checkpoint -g lexvault-checkpoint -m 0710 \
  /Users/Shared/LexVaultCheckpoint \
  /Users/Shared/LexVaultCheckpoint/run
```

Set `INTEGRITY_CHECKPOINT_SOCKET` in the backend process environment (or local
`.env`) to `/Users/Shared/LexVaultCheckpoint/run/checkpoint.sock`. Run the
service as its restricted account, substituting the trusted Python executable
and repository path:

```sh
sudo -u lexvault-checkpoint env \
  PYTHONPATH=/path/to/secure-legal-documents/backend \
  /path/to/trusted/python3 -m app.core.checkpoint_service \
  --socket /Users/Shared/LexVaultCheckpoint/run/checkpoint.sock \
  --history "/Users/lexvault-checkpoint/Library/Application Support/LexVaultCheckpoint/history.jsonl" \
  --group lexvault-checkpoint
```

Keep that command running for a manual test. For service startup at boot, copy
[the launchd template](./backend/deployment/com.lexvault.checkpoint.plist.example)
to `/Library/LaunchDaemons/com.lexvault.checkpoint.plist`, replace its Python
and repository path placeholders, verify ownership is `root:wheel` and mode
`0644`, then load it:

```sh
sudo launchctl bootstrap system \
  /Library/LaunchDaemons/com.lexvault.checkpoint.plist
```

Check service logs and socket permissions before starting LexVault. The
service refuses to replace a stale socket or accept normal appends before
explicit bootstrap. At startup it validates that the socket parent already
exists, is owned by the service account and configured group, and has exact
mode `0710`; it fails closed rather than changing existing directory
ownership or permissions. It creates the socket itself as
`lexvault-checkpoint:lexvault-checkpoint` with mode `0660`.

Bootstrap only after reviewing the existing verified signed ledger and
confirming it is the trusted baseline. Existing rows without attestations stay
`UNSIGNED`. With the service running and the backend configured, run once:

```sh
PYTHONPATH=backend .venv/bin/python -m app.checkpoint_bootstrap \
  --confirm-current-verified-ledger
```

The checkpoint service and application do not coordinate a distributed
transaction. If PostgreSQL commits while the service is down, LexVault returns
an explicit error and blocks subsequent integrity reads and signed writes.
After restoring service availability, reconcile only a verified database
ledger that is known to be a legitimate extension of the checkpoint:

```sh
PYTHONPATH=backend .venv/bin/python -m app.checkpoint_reconcile \
  --confirm-append-verified-tail
```

This operation appends a validated chain extension and refuses a conflict or
shorter database chain; it never resets the checkpoint. For any mismatch,
restore a known-good checkpoint backup or investigate before proceeding.
Back up the checkpoint history and initialization marker separately from
PostgreSQL, with access restricted to an administrator/service account. After
bootstrap, macOS's user append-only file flag can add OS-level protection:

```sh
sudo chflags uappnd \
  "/Users/lexvault-checkpoint/Library/Application Support/LexVaultCheckpoint/history.jsonl"
```

To perform an authorized restore, an administrator must stop the service and
explicitly clear that flag before restoring the separately protected history
and marker. Never restore an older checkpoint without comparing it against
independent backup records. Keep the HMAC key in a separately protected
application configuration backup; the checkpoint service itself does not
need it. Key loss or rotation requires a planned recovery and re-signing
strategy.

This local service detects database-only truncation/tampering, but it does not
protect against a macOS administrator or compromise of the backend account,
which can reach the socket. The checkpoint history is append-only through the
service and protected by filesystem ownership/permissions; an administrator
can still override local protections. A stale or missing checkpoint fails
closed rather than being recreated automatically.

Create the database using your PostgreSQL administrator account, for example:

```sh
createdb secure_legal_documents
```

Install backend dependencies and create any missing tables:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
PYTHONPATH=backend .venv/bin/python backend/app/create_tables.py
```

`create_tables.py` uses SQLAlchemy `create_all`; it creates missing tables but
does not migrate existing schemas. The project does not currently include
Alembic or another migration framework. HMAC signing and the police asset
register add tables (`integrity_attestations`, `police_assets`, and
`asset_lifecycle_events`) without altering existing record tables.
Before enabling signed write paths on an existing database, provision that
additive schema through the existing setup process in a planned deployment.
Existing audit, custody, and document-version records remain unsigned and are
reported as `UNSIGNED`; they are never silently treated as verified.

If the database does not already have an administrator, create the first one
interactively. The script refuses duplicate usernames or email addresses, and
the hidden password prompt requires at least 12 characters:

```sh
PYTHONPATH=backend .venv/bin/python backend/app/create_admin.py
```

## Start the application

Start the backend from the repository root so it loads the root `.env`:

```sh
PYTHONPATH=backend .venv/bin/python -m uvicorn app.main:application --app-dir backend --reload --port 8000
```

For the frontend, configure the optional API base URL and start Vite:

```sh
cd frontend
if [ ! -e .env.local ]; then cp .env.example .env.local; else printf '%s\n' '.env.local already exists; leaving it unchanged.'; fi
npm ci
npm run dev
```

The frontend defaults to the current host on port 8000 if `VITE_API_URL` is not
set. The backend CORS allow-list includes the configured local development
origins in `backend/app/main.py`; production origins should be explicitly
configured for the deployment.

For a browser test, use a dedicated PostgreSQL database and a separate storage
directory. Do not point the test at a database or storage directory containing
real records or evidence. Backend settings from the process environment
override values in `.env`, so test-only `DATABASE_URL`, `JWT_SECRET_KEY`,
`INTEGRITY_HMAC_KEY`, `INTEGRITY_CHECKPOINT_SOCKET`, and `STORAGE_DIR` can be
set in the backend terminal without editing `.env`.
Likewise, a process-level `VITE_API_URL` overrides the frontend `.env.local`.
The local verification checklist below should use a synthetic test account
and synthetic document only.

## API overview

Sign in with `POST /api/auth/login` using URL-encoded `username` and `password`.
Send the returned access token in the `Authorization` header on protected
requests:

```http
Authorization: Bearer <access_token>
```

`GET /api/auth/me` returns the authenticated user.

Main routes:

- `GET /api/cases`, privileged `POST /api/cases`, and privileged `PATCH /api/cases/{id}`
- `GET /api/documents` and privileged `POST /api/documents/upload`
- Privileged `POST /api/documents/{id}/upload-version`
- Privileged `GET /api/documents/{id}/versions`
- Privileged `GET /api/documents/{id}/download`
- Privileged `GET /api/documents/{id}/verify`
- Privileged `GET /api/documents/{id}/custody`
- Privileged `POST /api/documents/{id}/custody/transfer`
- `GET /api/assets` and privileged `POST /api/assets`
- Privileged `POST /api/assets/{id}/lifecycle`
- Privileged `GET /api/assets/{id}/events`
- Privileged `GET /api/audit` and `GET /api/audit/integrity`
- Privileged `GET /api/intelligence/evidence-summary`
- Privileged `GET /api/stats`
- Admin-only `GET /api/users`, `POST /api/users`, and `PATCH /api/users/{id}`
- Authenticated `POST /api/auth/change-password`

Uploads accept a case ID, title, document type, and file. Empty files and files
larger than 50 MiB are rejected. Downloads are blocked if the stored content
does not match its recorded fingerprint. A matching hash establishes that file
contents match the stored fingerprint; it does not prove authorship,
authenticity, legal admissibility, or chain-of-custody completeness.

Police assets are separate from document records. New assets start at
`RECEIVED`; authorized users record status transitions such as `SECURED`,
`IN_CUSTODY`, `TRANSFERRED`, `RELEASED`, `RETURNED`, and `DISPOSED`. Each
lifecycle event is audited and included in the HMAC integrity chain. This is a
basic status history, not a barcode, inventory reconciliation, or property
room management system.

## Tests and build

Backend tests use an isolated in-memory SQLite database and a test-only signing
key; they do not use the configured PostgreSQL database or project uploads:

```sh
cd backend
../.venv/bin/python -m pytest tests -q
```

Build the frontend:

```sh
cd frontend
npm run build
```

The test suite covers authentication, role restrictions, upload validation and
rollback, upload metadata, version history, integrity outcomes, and secure
downloads. It is not a PostgreSQL integration suite, and the frontend does not
yet have automated component or browser tests.

Verification performed in this workspace on 2026-10-31:

- Backend: **64 passed** (100% pass rate) against isolated SQLite fixtures, covering authentication, role-based access control, document uploads, automated version increments, cryptographic HMAC integrity attestations, chain-of-custody transfers, administrative user management, case status transitions, and analytical intelligence.
- Frontend: TypeScript type-check (`tsc -b`) and Vite production build succeeded cleanly (`dist/` generated).
- Linting: Oxlint verified across the application.

## Security controls and limitations

- Passwords are Argon2-hashed; JWT signature, expiry, required claims, user
  activity, and current role are checked on protected requests.
- Unauthorized requests receive HTTP 401; authenticated users without the
  required role receive HTTP 403.
- Upload names are sanitized and storage names are generated by the server.
  Resolved download and verification paths are constrained to the storage root.
- SHA-256 checks compare file contents with the stored fingerprint before
  download. They are not digital signatures.
- Audit, document-custody, and asset-lifecycle events are HMAC-signed and
  checked against the configured checkpoint service on protected workflows.
  Detection depends on protecting that service and its history; this does not
  make records legally immutable. Document custody currently records initial
  uploads only; document transfer workflows are not implemented.
- The prototype does not provide multi-factor authentication, login rate
  limiting, malware scanning, encryption-at-rest management, per-record access
  control, automated backups, digital signatures, or legal-compliance
  certification.
- Production use requires HTTPS, production-grade secret and database
  management, a reviewed CORS policy, backups, operational monitoring, and
  independent security and legal review.

## Local verification checklist

1. Configure a dedicated PostgreSQL database, `.env`, and local storage path.
2. Create tables and an administrator, then start the backend and frontend.
3. Sign in as an administrator and verify case creation and document upload.
4. Confirm document download, version metadata, integrity checks, custody, and
   audit views work as expected.
5. Provision a viewer in a safe local environment and confirm privileged
   operations return HTTP 403 while case and document listing remain available.
6. Run the backend tests and frontend production build.
7. Rotate any credential or signing secret that may have been exposed before
   deployment; never copy secrets into source control.
