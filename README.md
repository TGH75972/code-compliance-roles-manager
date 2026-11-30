# Role & Permissions Manager for Code Compliance Research

![Python](https://img.shields.io/badge/Python-3.13%2B-blue?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-success)
![Test Coverage](https://img.shields.io/badge/Coverage-91%25-brightgreen)
![CI Status](https://img.shields.io/badge/GitHub%20Actions-Passing-brightgreen?logo=github)
![License](https://img.shields.io/badge/Compliance-FOSSology%20Aligned-orange)

A modular, zero-dependency Python 3 **Role-Based Access Control (RBAC)** and governance system built for open-source code compliance workflows and security research environments (such as FOSSology-style compliance tools and repositories handling reverse-engineering research).

This tool enforces the **Principle of Least Privilege**, provides dynamic single and bulk web-based role assignment, and maintains a **SHA-256 hash-chained, append-only audit log** for every permission modification to ensure strict legal and technical accountability.

---

## Table of Contents

- [Project Overview & Theme](#project-overview--theme)
- [Key Features](#key-features)
- [System Architecture & Data Flow](#system-architecture--data-flow)
- [Repository Structure](#repository-structure)
- [Tech Stack](#tech-stack)
- [Quick Start Guide](#quick-start-guide)
- [REST API Endpoints](#rest-api-endpoints)
- [Security & Governance Matrix](#security--governance-matrix)
- [Testing & CI](#testing--ci)
- [License & Attribution](#license--attribution)

---

## Project Overview & Theme

In code compliance research, handling third-party binaries, decompiled software, and legal licensing disclosures requires fine-grained access governance. Coarse single-tier admin/user permission models create severe security and compliance vulnerabilities:

- **Reviewers** examining license findings should not hold self-approval privileges.
- **Approvers** sign off on legal clearances without modifying underlying static analysis configurations.
- **Auditors** require read-only verification access without the ability to alter historical compliance records.

This project bridges that gap with a declarative JSON permission model, a resilient Python REST and static server, an interactive dark-themed web interface, and cryptographic audit verification.

---

## Key Features

- **Granular RBAC Definitions**: Explicit role-to-permission mappings for **Reviewer**, **Approver**, and **Auditor** roles stored in `data/roles_permissions.json` with $O(1)$ hash-map user lookups.
- **SHA-256 Hash-Chained Audit Log**: Append-only `data/audit_log.jsonl` records `actor_id`, `target_user_id`, `old_role`, `new_role`, `reason`, timezone-aware ISO-8601 UTC timestamps, `prev_hash`, and canonical `entry_hash` (`GET /verify-audit` returns HTTP `200` when valid or `409` if tampering is detected).
- **Resilient JSONL Parser & Writer**: Uses `json.JSONDecoder().raw_decode()` with cursor tracking to safely parse multi-line or concatenated JSON objects, and binary `os.SEEK_END` checks to guarantee newline separation before appending.
- **Atomic Bulk Role Assignment**: `POST /bulk-assign` pre-validates entire multi-user batches in a simulated snapshot before mutating state, rolling back cleanly on invalid roles, duplicates, or last-auditor violations.
- **Last-Auditor Safeguard**: Blocks any single or bulk role update that would reduce active `auditor` accounts below `1`.
- **Production-Ready Python Server**: Standard-library `ThreadingHTTPServer` (`server.py`) supporting `HOST` and `PORT` environment variables, `HEAD` requests (`do_HEAD()`), graceful empty/malformed JSON payload handling, and `BASE_DIR`-anchored file paths.
- **Interactive Dark-Mode Web UI**: Responsive HTML5, CSS3, and Vanilla JavaScript interface featuring color-coded role badges, multi-select bulk updates, live `Audit Chain Verified (SHA-256)` status indicator, newest-first audit log filtering (by user, role, and date) with 12-character monospace hash previews, and instant client-side `Blob` CSV/JSON snapshot exports.
- **FOSSology Permission Adapter**: `fossology_adapter.py` maps composite RBAC permissions to upstream FOSSology `PLUGIN_DB_*` privilege constants (`PLUGIN_DB_NONE=0` through `PLUGIN_DB_ADMIN=3`).
- **Automated CI & High Test Coverage**: Automated unit test discovery via GitHub Actions on Python 3.13 achieving **91% code coverage** (exceeding the 85% PRD benchmark).

---

## System Architecture & Data Flow

```text
[ Admin / Auditor ] ──► [ Web UI (HTML5 / CSS3 / Vanilla JS) ]
                                  │
                                  ▼ (REST API & JSON Validation)
                     [ Python 3 Governance Engine (server.py / role_manager.py) ]
                     ├── O(1) User-Role Map & Last-Auditor Guard
                     ├── Atomic Bulk Transaction Validator
                     ├── FOSSology Privilege Adapter (fossology_adapter.py)
                     └── SHA-256 Hash-Chained JSONL Logger (raw_decode)
                                  │
                 ┌────────────────┴────────────────┐
                 ▼                                 ▼
   [ data/audit_log.jsonl ]          [ CSV / JSON Role Snapshots ]
```

---

## Repository Structure

```text
code-compliance-roles-manager/
├── .github/
│   └── workflows/
│       └── tests.yaml            # Python 3.13 GitHub Actions CI workflow
├── data/
│   ├── roles_permissions.json    # Declarative RBAC role and permission definitions
│   ├── users.json                # User registry and current role assignments
│   └── audit_log.jsonl           # Append-only SHA-256 hash-chained audit trail
├── frontend/
│   ├── index.html                # Semantic UI layout & audit log viewer
│   ├── styles.css                # High-contrast dark theme & role badges
│   └── app.js                    # Interactive controller, filters, & Blob exports
├── tests/
│   ├── test_milestone1.py        # Core RBAC, validation, & last-auditor unit tests
│   └── test_month2_features.py   # SHA-256 tamper, bulk rollback, HEAD, & adapter tests
├── role_manager.py               # Core RBAC engine, hash chaining, & CSV exporter
├── server.py                     # ThreadingHTTPServer REST API & static file server
├── fossology_adapter.py          # FOSSology PLUGIN_DB_* permission flag mapper
├── SECURITY_MODEL.md             # Formal threat model, invariants, & privilege matrix
└── README.md                     # Project documentation and quickstart guide
```

---

## Tech Stack

- **Backend**: Python 3.8+ (tested on Python 3.13 / 3.14; standard library `http.server`, `json`, `hashlib`, `csv`, `unittest`, `datetime`, `os`)
- **Frontend**: HTML5, CSS3 (Grid/Flexbox), Vanilla JavaScript (ES6+, Fetch API, Blob API)
- **CI/CD & Tooling**: Git, GitHub, GitHub Actions

---

## Quick Start Guide

### Prerequisites

- **Python 3.8 or higher** (`3.13` recommended)
- Any modern web browser (Chrome, Edge, Firefox, Safari)

### Installation & Running

1. **Clone the Repository**:

   ```bash
   git clone https://github.com/TGH75972/code-compliance-roles-manager.git
   cd code-compliance-roles-manager
   ```

2. **Run the Unit Test Suite**:

   ```bash
   python -m unittest discover -s tests -p "test_*.py" -v
   ```

3. **Start the Server**:

   ```bash
   python server.py
   ```

   By default, the server binds to `http://127.0.0.1:8080`. You can customize the host and port via environment variables:

   ```powershell
   # PowerShell
   $env:HOST="0.0.0.0"; $env:PORT="8080"; python server.py
   ```

   ```bash
   # Bash / Linux / macOS
   HOST=0.0.0.0 PORT=8080 python3 server.py
   ```

4. **Open the Dashboard**:

   Navigate to `http://127.0.0.1:8080` in your browser to assign roles, inspect the SHA-256 audit chain, filter audit logs, and export CSV/JSON role snapshots.

---

## REST API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` / `HEAD` | `/health` | Server health-check probe (`200 OK`) |
| `GET` / `HEAD` | `/users` | Returns all users with resolved effective permissions |
| `GET` / `HEAD` | `/roles` | Returns configured RBAC role definitions |
| `GET` / `HEAD` | `/logs` | Returns parsed audit log entries via `raw_decode()` |
| `GET` / `HEAD` | `/verify-audit` | Verifies full SHA-256 hash chain (`200` valid, `409` tampered) |
| `GET` / `HEAD` | `/export-report` | Downloads a timestamped CSV snapshot (`roles_snapshot.csv`) |
| `POST` | `/assign-role` | Validates and applies a single user role update |
| `POST` | `/bulk-assign` | Atomically validates and applies batch role updates |

---

## Security & Governance Matrix

| Role | `read_findings` | `examine_license` | `add_comments` | `sign_off_clearance` | `approve_decision` | `view_audit_log` | `export_reports` | FOSSology Flag |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Reviewer** | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | `PLUGIN_DB_WRITE` |
| **Approver** | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | `PLUGIN_DB_ADMIN` |
| **Auditor** | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ | ✅ | `PLUGIN_DB_READ` |

For full threat assumptions and invariant details, see [`SECURITY_MODEL.md`](./SECURITY_MODEL.md).

---

## Testing & CI

Every `push` and `pull_request` to `main` triggers [`.github/workflows/tests.yaml`](./.github/workflows/tests.yaml) on `ubuntu-latest` with **Python 3.13**, executing verbose unit test discovery across all Milestone 1 and Month 2 test suites (**91% overall code coverage**).

---

## License & Attribution

Developed as part of the **On-the-Job Training (OJT) Open Source Track** by **Harshit Yadav**, conforming to FOSSology architectural patterns and open-source compliance standards.