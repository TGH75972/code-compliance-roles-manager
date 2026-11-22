# Security Model

## Roles
- Reviewer: read_findings, examine_license, add_comments
- Approver: read_findings, examine_license, add_comments, sign_off_clearance, approve_decision
- Auditor: read_findings, view_audit_log, export_reports

## Audit Log Integrity
- Entries are appended to data/audit_log.jsonl.
- Each entry stores prev_hash and entry_hash using SHA-256.
- The first entry uses 64 zeros as prev_hash.
- check_chain verifies hash links and record hashes across all entries.

## Role Safeguards
- Prevents demoting or removing the last active auditor.
- bulk_assign validates every item before changing user roles or writing logs.

## FOSSology Integration
- fossology_adapter.py maps RBAC permissions to PLUGIN_DB_READ, PLUGIN_DB_WRITE, and PLUGIN_DB_ADMIN.