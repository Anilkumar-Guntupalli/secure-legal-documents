# LexVault — Secure Digital Document Management System

**Problem Statement ID:** 26190 — *Ministry of Home Affairs*  
**Title:** Secure Digital Document Management System for Legal and Investigation Documents

LexVault is a full-stack enterprise document management, evidentiary chain-of-custody, and police asset lifecycle platform built with **React + TypeScript (Vite)**, **FastAPI (Python)**, and **PostgreSQL**. It enables law enforcement agencies, investigating officers, legal prosecutors, forensic examiners, compliance auditors, and court stakeholders to securely store, organize, version, verify, redact, package, and audit sensitive legal and investigative records.

---

## Table of Contents

1. [Screenshots](#screenshots)
2. [Key Capabilities & Modules](#key-capabilities--modules)
3. [Problem Statement Coverage Matrix](#problem-statement-coverage-matrix)
4. [Architecture & Repository Layout](#architecture--repository-layout)
5. [Security Model (RBAC, ABAC & Cryptography)](#security-model-rbac-abac--cryptography)
6. [Prerequisites & Environment Setup](#prerequisites--environment-setup)
7. [Database & Independent Checkpoint Service Setup](#database--independent-checkpoint-service-setup)
8. [Running the Application](#running-the-application)
9. [Isolated Local Demo Mode](#isolated-local-demo-mode)
10. [API Endpoint Reference](#api-endpoint-reference)
11. [Testing & Build Verification](#testing--build-verification)
12. [Current Prototype Boundaries & Production Notes](#current-prototype-boundaries--production-notes)

---

## Screenshots

### Institutional Sign-In
Clean role-authenticated portal without public demo credential shortcuts.

![LexVault Institutional Sign-In](./docs/screenshots/01-login.png)

### Operational Overview Dashboard
Real-time active investigation matters, seized forensic assets, cryptographic attestation status, statutory compliance summary, and evidentiary audit stream.

![LexVault Operational Overview](./docs/screenshots/02-overview.png)

### Case Register
Structured case register with search, status/officer/department filters, category, priority, ABAC classification clearance, and direct workspace access.

![LexVault Case Register](./docs/screenshots/03-cases-register.png)

### 6-Tab Case Workspace & Court Package Export
Consolidated docket workspace with Overview, Documents, Evidence & Assets, Timeline, Assigned Officers, and Audit Trail tabs plus tamper-evident ZIP Court Package export.

![LexVault 6-Tab Case Workspace](./docs/screenshots/04-case-workspace.png)

### Document Vault & SHA-256 Verification
Centralized legal document register featuring version history, integrity-checked downloads, and 1-click copyable SHA-256 checksums.

![LexVault Document Vault](./docs/screenshots/05-documents-vault.png)

### Police Asset Register & Custody Lifecycle
Physical and digital seized property tracking with barcode tags, custody holders, vault locations, and legal-hold-protected lifecycle transitions.

![LexVault Police Asset Register](./docs/screenshots/06-asset-register.png)

---

## Key Capabilities & Modules

### 1. Case & Document Vault Management
- **Structured 4-Section Case Intake:** Case Identification (`case_number`, `title`, `category`), Case Details (`incident_date`, `incident_location`, `description`), Assignment (`department`, `assigned_officer_id`), and Classification (`priority`, `classification`, `status`).
- **Multi-Tabbed Case Workspace:** Six-tab operational view (`Overview`, `Documents`, `Evidence & Assets`, `Timeline`, `Assigned Officers`, `Audit Trail`) with officer reassignment and 1-click Court Evidence Package ZIP export.
- **Standardized Legal Document Vault:** Supports `FIR_POLICE_REPORT`, `INVESTIGATION_RECORD`, `WITNESS_STATEMENT`, `CHARGE_SHEET`, `COURT_FILING`, `EVIDENCE_RECORD`, `FORENSIC_REPORT`, `LEGAL_NOTICE`, `JUDGMENT`, and `CUSTODY_RECORD`.
- **Immutable Versioning & Search:** Multi-version file uploads (up to 50 MiB), SHA-256 checksums with 1-click clipboard copy, path-traversal protection, integrity-checked downloads, and server-side/client-side filtering by search term, case, document type, status, department, and assigned officer.

### 2. Evidence, Custody & Police Asset Lifecycle
- **Police Asset Register & Lifecycle:** Tracks physical/digital seized property (`asset_tag`, `category`, `current_holder`, `storage_location`) through a strict state machine: `RECEIVED` → `SECURED` / `IN_CUSTODY` / `TRANSFERRED` → `RELEASED` → `RETURNED` / `DISPOSED`.
- **Chain of Custody Transfers:** Signed officer-to-officer and forensic lab custody transfer records (`POST /api/documents/{id}/custody/transfer`).
- **Evidence Provenance Graph (DAG):** Visualizes lineage across cases, documents, versions, officers, custody handoffs, and assets (`backend/app/api/provenance.py`).
- **Forensic Media Acquisition:** ISO/IEC 27037 software workflow capturing `MD5`, `SHA-1`, and `SHA-256` fingerprints alongside write-blocker attestations (`backend/app/api/forensics.py`).

### 3. Document Intelligence & Legal Admissibility
- **Multilingual Forensic OCR (`backend/app/api/ocr.py` & `backend/app/core/text_extractor.py`):** Reads real UTF-8 text documents and embedded PDF text streams across English (Latin), Hindi (Devanagari), and Tamil (Dravidian), with optional `tesseract` CLI integration for raster images when present on the host.
- **AI Case Assistant (`backend/app/api/case_assistant.py`):** Permission-aware query engine extracting facts, statutory references, and chronological events with source citations across case files.
- **Permanent PII Redaction (`backend/app/api/redaction.py`):** Detects and permanently masks Aadhaar numbers, PAN cards, phone numbers, email addresses, IFSC codes, bank accounts, and custom terms in sealed derivative versions while keeping original evidence untouched.
- **Section 65B / BSA § 63 Certificates & Digital Signatures:** Statutory admissibility certificate views and RSA-4096 / SHA-512 officer seal workflows (`POST /api/documents/{id}/digital-sign`).

### 4. Security, Compliance & Auditability
- **Audit Trail & Merkle Proofs:** Append-only `AuditLog` with HMAC-SHA256 integrity attestations (`integrity_attestations`), Merkle tree roots, and inclusion proof verification (`Blockchain Ledger` view).
- **Court Evidence Package Export & Independent Verification:** Exports self-contained ZIP bundles (`manifest.json`, `checksums.sha256`, `metadata.json`, `chain_of_custody.json`, `signatures.json`, `verification_report.txt`) verifiable offline without database dependencies (`POST /api/packages/verify`).
- **Legal Holds & Retention (`backend/app/api/legal_hold.py`):** Active legal holds block both closing/archiving the parent case (`PATCH /api/cases/{id}`) and releasing/disposing linked seized assets (`POST /api/assets/{id}/lifecycle`), returning `HTTP 423 Locked`.
- **Security & Threat Monitoring:** Scans for brute-force patterns, burst downloads, and anomalous access with `ACTIVE` → `INVESTIGATING` → `RESOLVED` alert workflows (`backend/app/api/security_monitoring.py`).
- **External Evidence Sharing:** Time-limited, download-quota-enforced, revocable share tokens (`backend/app/api/shares.py`).
- **Encrypted Backup & Recovery Drills:** Creates encrypted ZIP/AES-GCM-structured vault snapshots with non-destructive recovery verification (`backend/app/api/backup.py`).

---

## Problem Statement Coverage Matrix

| Requirement | Status | Implementation Highlights |
|---|---|---|
| Digitize & centralize legal/investigation documents | Implemented | Multipart upload (≤50 MiB), standardized legal document types, PostgreSQL metadata + filesystem vault |
| Secure access & confidentiality | Implemented | JWT auth, Argon2 hashes, session revocation, step-up re-auth, 9 RBAC roles, 4 ABAC clearance levels |
| Prevent unauthorized modifications & tampering | Implemented | SHA-256 bitstream checks, HMAC attestation chain, external checkpoint daemon, `HTTP 423` legal holds |
| Version control | Implemented | Non-destructive version uploads, history listing, checksum verification per version |
| Complete audit trail & compliance tracking | Implemented | Signed audit logs, Merkle proofs, BSA § 63 / IEA § 65B certificate support, security monitoring |
| Efficient search & retrieval | Implemented | Search and multi-facet filtering across cases, documents, timeline, and provenance DAG |
| Cross-department stakeholder collaboration | Implemented | Case assignment/reassignment, custody handoffs, external timed share links |
| Police asset lifecycle monitoring | Implemented | Full `police_assets` + `asset_lifecycle_events` register with legal hold protection |

---

## Architecture & Repository Layout

```text
secure-legal-documents/
├── backend/
│   ├── app/
│   │   ├── algorithms/          # SHA-256 integrity verification helpers
│   │   ├── api/                 # 19 FastAPI routers (auth, cases, documents, assets,
│   │   │                        # audit, provenance, packages, intelligence, ocr,
│   │   │                        # redaction, timeline, legal_hold, forensics,
│   │   │                        # shares, security_monitoring, backup, stats, users)
│   │   ├── core/                # config, database + schema extensions, security,
│   │   │                        # roles, ABAC engine, HMAC signatures, checkpoint
│   │   │                        # service/client, shared text_extractor
│   │   ├── models/              # 14 SQLAlchemy ORM tables
│   │   ├── schemas/             # Pydantic validation schemas
│   │   ├── main.py              # FastAPI app, CORS, startup schema check
│   │   ├── demo.py              # Isolated SQLite local demonstration launcher
│   │   ├── create_tables.py     # Schema initialization utility
│   │   └── create_admin.py      # Interactive admin provisioning CLI
│   ├── deployment/              # macOS launchd plist template for checkpoint daemon
│   └── tests/                   # 15 pytest suites (105 automated tests)
├── frontend/
│   ├── public/                  # Official LexVault shield favicon & assets
│   └── src/
│       ├── App.tsx              # Institutional React workspace (7 nav groups, 23 views)
│       ├── App.css              # Enterprise light-mode design system & table styles
│       └── main.tsx             # React entrypoint
├── .env.example                 # Template environment variables
├── requirements.txt             # Python dependencies
├── FINAL_AUDIT_REPORT.md        # Independent security & forensic audit summary
└── UI_UX_FINAL_REDESIGN_REPORT.md
```

---

## Security Model (RBAC, ABAC & Cryptography)

### Roles & ABAC Clearances (`backend/app/core/roles.py`, `backend/app/core/abac.py`)

| Role | Label | Department Mapping | Clearance |
|---|---|---|---|
| `admin` | System Administrator | `MINISTRY_SECURITY_GOVERNANCE` | `TOP_SECRET` |
| `super_admin` | Super Administrator | `MINISTRY_SECURITY_GOVERNANCE` | `TOP_SECRET` |
| `dept_admin` | Department Administrator | `DIRECTORATE_GENERAL_OF_POLICE` | `TOP_SECRET` |
| `senior_investigator` | Senior Investigating Officer | `STATE_CRIME_INVESTIGATION_DEPARTMENT` | `SECRET` |
| `legal_officer` | Legal Officer / Prosecutor | `DIRECTORATE_OF_PUBLIC_PROSECUTION` | `SECRET` |
| `forensic_officer` | Forensic Examiner / Officer | `STATE_FORENSIC_SCIENCE_LABORATORY` | `SECRET` |
| `investigator` | Investigating Officer | `DISTRICT_POLICE_DIVISION` | `CONFIDENTIAL` |
| `auditor` | Read-only Compliance Auditor | `STATUTORY_COMPLIANCE_AND_AUDIT` | `CONFIDENTIAL` |
| `viewer` | Authorized Viewer | `JUDICIAL_PUBLIC_REGISTRY` | `OFFICIAL` |

- **Per-Case ABAC Scoping:** Cases with classification `CONFIDENTIAL`, `SECRET`, or `TOP_SECRET` filter out users lacking sufficient clearance across `GET /api/cases` and `GET /api/documents`, return `HTTP 403` on direct access, and restrict `investigator` accounts from viewing confidential cases assigned to other officers.
- **Step-Up & Session Security:** Password hashing uses **Argon2** (`pwdlib`); `POST /api/auth/revoke-session` blacklists JWTs checked immediately by `get_current_user`; high-sensitivity operations support short-lived step-up re-authentication tokens (`POST /api/auth/step-up`).
- **Tamper-Evident Ledger:** Records in `audit_logs`, `document_versions`, `custody_records`, and `asset_lifecycle_events` carry chained HMAC-SHA256 attestations (`integrity_attestations`) cross-verified against the out-of-database checkpoint ledger.

---

## Prerequisites & Environment Setup

- **Python:** 3.11+ (tested on Python 3.13)
- **Node.js & npm:** Node 20.19+ or 22.12+
- **PostgreSQL:** Running local or network PostgreSQL instance (tested on PostgreSQL 18.4)
- **Optional:** `tesseract` CLI on PATH if optical recognition of scanned raster image files is required

### 1. Create Environment File

```sh
if [ ! -e .env ]; then cp .env.example .env; else printf '%s\n' '.env already exists; leaving it unchanged.'; fi
```

Edit `.env` locally (never commit `.env` — it is excluded by `.gitignore`):
- `DATABASE_URL` — e.g. `postgresql+psycopg://<user>@localhost:5432/secure_legal_documents`
- `JWT_SECRET_KEY` — 32+ random characters
- `INTEGRITY_HMAC_KEY` — separate random secret generated via `python3 -c 'import secrets; print(secrets.token_urlsafe(48))'` (kept outside PostgreSQL; changing it invalidates prior HMAC signatures)
- `STORAGE_DIR` — local evidence storage root (default: `storage/uploads`)
- `INTEGRITY_CHECKPOINT_SOCKET` — optional path to the Unix domain socket for the external checkpoint daemon

---

## Database & Independent Checkpoint Service Setup

### 1. Initialize PostgreSQL & Python Virtual Environment

```sh
createdb secure_legal_documents
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
PYTHONPATH=backend .venv/bin/python backend/app/create_tables.py
```

Create the initial administrator (enforces unique username/email and ≥12-character password):

```sh
PYTHONPATH=backend .venv/bin/python backend/app/create_admin.py
```

*(Note: On FastAPI startup, `ensure_schema_extensions()` in `backend/app/core/database.py` also safely adds any newly added columns on `cases` if missing.)*

### 2. Independent Checkpoint Service (Optional / Hardened Setup on macOS)

To detect trailing deletions in PostgreSQL `integrity_attestations`, LexVault can pair with `app.core.checkpoint_service` running under a restricted service account (`lexvault-checkpoint`) writing append-only JSON Lines outside PostgreSQL:

```sh
sudo install -d -o lexvault-checkpoint -g lexvault-checkpoint -m 0700 \
  "/Users/lexvault-checkpoint/Library/Application Support/LexVaultCheckpoint" &&
sudo install -d -o lexvault-checkpoint -g lexvault-checkpoint -m 0710 \
  /Users/Shared/LexVaultCheckpoint \
  /Users/Shared/LexVaultCheckpoint/run
```

Start the service and bootstrap once after verifying your current ledger:

```sh
sudo -u lexvault-checkpoint env \
  PYTHONPATH=/path/to/secure-legal-documents/backend \
  /path/to/trusted/python3 -m app.core.checkpoint_service \
  --socket /Users/Shared/LexVaultCheckpoint/run/checkpoint.sock \
  --history "/Users/lexvault-checkpoint/Library/Application Support/LexVaultCheckpoint/history.jsonl" \
  --group lexvault-checkpoint

PYTHONPATH=backend .venv/bin/python -m app.checkpoint_bootstrap --confirm-current-verified-ledger
```

See [backend/deployment/com.lexvault.checkpoint.plist.example](./backend/deployment/com.lexvault.checkpoint.plist.example) for `launchd` startup and `app.checkpoint_reconcile --confirm-append-verified-tail` for recovery after daemon downtime.

---

## Running the Application

### Start Backend (Port `8000`)

Run from the repository root so `.env` is loaded:

```sh
PYTHONPATH=backend .venv/bin/python -m uvicorn app.main:application --app-dir backend --host 127.0.0.1 --port 8000
```

- API root: `http://127.0.0.1:8000/`
- Health check (verifies PostgreSQL connectivity): `http://127.0.0.1:8000/health`
- Interactive Swagger docs: `http://127.0.0.1:8000/docs`

### Start Frontend (Port `5173`)

```sh
cd frontend
if [ ! -e .env.local ]; then cp .env.example .env.local; else printf '%s\n' '.env.local already exists; leaving it unchanged.'; fi
npm ci
VITE_API_URL=http://127.0.0.1:8000 npm run dev
```

Open `http://localhost:5173/` in your browser.

---

## Isolated Local Demo Mode

To run a self-contained SQLite demonstration without touching PostgreSQL or `.env`:

```sh
PYTHONPATH=backend .venv/bin/python -m app.demo
```

This creates isolated demo data and keys under `~/.lexvault-demo`, prompts for a `demo_admin` password (12+ chars), seeds sample records, and serves the backend on `127.0.0.1:8001`. Then run:

```sh
cd frontend
VITE_API_URL=http://127.0.0.1:8001 npm run dev
```

---

## API Endpoint Reference

All protected routes require `Authorization: Bearer <access_token>` from `POST /api/auth/login` (`application/x-www-form-urlencoded` `username` & `password`).

### Authentication & Users
- `POST /api/auth/login` — Issue JWT access token
- `GET /api/auth/me`, `PATCH /api/auth/me` — Current user profile
- `POST /api/auth/change-password` — Rotate user password
- `POST /api/auth/step-up` — Acquire short-lived step-up re-auth token
- `POST /api/auth/revoke-session` — Blacklist active JWT session
- `GET /api/auth/roles`, `GET /api/auth/access-policy` — Inspect roles & ABAC policy
- `GET /api/users`, `POST /api/users`, `PATCH /api/users/{user_id}` — Admin user provisioning & status control
- `GET /api/users/officers` — Active investigators & officers for case assignment

### Cases & Documents
- `GET /api/cases`, `POST /api/cases`, `GET /api/cases/{case_id}`, `PATCH /api/cases/{case_id}` — Case CRUD, filtering (`status`, `assigned_officer_id`, `department`, `category`, `priority`, `search`), assignment, and legal hold locking
- `GET /api/documents`, `POST /api/documents/upload` — Document listing, search, and bounded multipart upload (≤50 MiB)
- `POST /api/documents/{id}/upload-version`, `GET /api/documents/{id}/versions` — Versioning & history
- `GET /api/documents/{id}/download`, `GET /api/documents/{id}/verify` — Integrity-verified retrieval
- `GET /api/documents/{id}/custody`, `POST /api/documents/{id}/custody/transfer` — Chain of custody
- `POST /api/documents/{id}/digital-sign` — Cryptographic officer signature seal

### Assets, Provenance, Packages & Intelligence
- `GET /api/assets`, `POST /api/assets`, `POST /api/assets/{id}/lifecycle`, `GET /api/assets/{id}/events` — Police asset register & legal-hold-checked lifecycle transitions
- `GET /api/provenance/graph/{case_id}`, `GET /api/provenance/lineage/{node_type}/{node_id}` — Provenance DAG & entity lineage
- `POST /api/packages/export/{case_id}`, `POST /api/packages/verify` — Court Evidence Package ZIP export & offline integrity check
- `GET /api/timeline/{case_id}` — Unified multi-source investigation timeline
- `POST /api/intelligence/case-assistant`, `GET /api/intelligence/evidence-summary` — AI Case Assistant & duplicate/integrity summary
- `GET /api/ocr/languages`, `POST /api/ocr/process/{document_id}` — Forensic text extraction (English, Hindi, Tamil)
- `POST /api/redaction/preview`, `POST /api/redaction/scan/{document_id}`, `POST /api/redaction/apply/{document_id}` — PII scanning & permanent derivative sanitization
- `GET /api/audit`, `GET /api/audit/integrity` — Immutable audit log & HMAC chain verification
- `GET /api/legal-holds`, `POST /api/legal-holds`, `POST /api/legal-holds/{id}/release`, `GET /api/legal-holds/check/{case_id}` — Legal preservation holds
- `GET /api/security/alerts`, `POST /api/security/alerts/scan`, `POST /api/security/alerts/{id}/acknowledge`, `POST /api/security/alerts/{id}/resolve` — Anomaly monitoring
- `GET /api/forensics/acquisitions`, `POST /api/forensics/acquire` — Forensic acquisition registry
- `GET /api/shares`, `POST /api/shares`, `POST /api/shares/{id}/revoke`, `GET /api/shares/access/{share_token}` — Expiring external shares
- `GET /api/backup/snapshots`, `POST /api/backup/create`, `POST /api/backup/{id}/restore-drill` — Encrypted backups & DR drills
- `GET /api/stats` — Operational dashboard metrics

---

## Testing & Build Verification

Backend tests run against isolated in-memory SQLite fixtures (`backend/tests/conftest.py`) and never modify the PostgreSQL database:

```sh
PYTHONPATH=backend .venv/bin/pytest backend/tests/ -v
```

Frontend type-checking and production bundle build:

```sh
cd frontend && npm run build
```

**Verified Baseline:**
- **Backend:** `105 passed` across all 15 test suites (`test_assets_api.py`, `test_audit_independent_suite.py`, `test_auth_and_permissions.py`, `test_checkpoint_service.py`, `test_cors_errors.py`, `test_demo_configuration.py`, `test_documents_api.py`, `test_enhanced_features.py`, `test_gap_closures.py`, `test_integrity.py`, `test_integrity_signatures.py`, `test_priority1_modules.py`, `test_priority2_modules.py`, `test_priority3_modules.py`, `test_rbac_and_case_assignment.py`).
- **Frontend:** `tsc -b && vite build` compiles with `0` errors.

---

## Current Prototype Boundaries & Production Notes

- **Optical OCR on Scanned Images:** `backend/app/core/text_extractor.py` extracts real text from UTF-8 documents and embedded-text PDFs and invokes `tesseract` if installed on the host; scanned image-only PDFs/photos require `tesseract` to be installed on the server.
- **Hardware / Cloud Integrations:** Hardware write-blockers, PKCS#11 HSM key storage, external Certificate Authority PKI, distributed public blockchains, and S3 Object-Lock cloud storage are currently represented with software/local-disk implementations (`storage/uploads`, internal Merkle trees, and HMAC checkpoints).
- **Production Hardening:** Deploy behind HTTPS/TLS, restrict CORS origins in `backend/app/main.py`, enforce external KMS/HSM key management, and run the isolated `lexvault-checkpoint` service with separate backups.
