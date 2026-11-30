# Security Model — Role & Permissions Manager for Code Compliance

## 1. Role Hierarchy & Privilege Matrix
| Role | Permissions | FOSSology Flag |
| :--- | :--- | :--- |
| `reviewer` | `read_findings`, `examine_license`, `add_comments` | `PLUGIN_DB_WRITE` |
| `approver` | `read_findings`, `examine_license`, `add_comments`, `sign_off_clearance`, `approve_decision` | `PLUGIN_DB_ADMIN` |
| `auditor` | `read_findings`, `view_audit_log`, `export_reports` | `PLUGIN_DB_READ` |

## 2. Core Safeguards
- **Separation of Duties:** Reviewers cannot self-approve license clearances (`approve_decision` is isolated to `approver`).
- **Last-Auditor Guard:** Any single or bulk role update that reduces active `auditor` accounts below `1` is rejected before mutating state.
- **Atomic Bulk Transactions:** `bulk_assign_roles()` validates every item in a simulated snapshot prior to persisting changes or writing audit logs.
- **SHA-256 Hash-Chained Audit Log:** Every record in `data/audit_log.jsonl` stores `prev_hash` and a canonical `entry_hash` (`json.dumps(..., sort_keys=True)`), verifiable via `GET /verify-audit` (returns HTTP `409` on tamper detection).