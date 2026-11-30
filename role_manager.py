import csv
import hashlib
import io
import json
import os
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")


class RolePermissionsManager:
    def __init__(self, roles_file=None, users_file=None, log_file=None):
        self.roles_file = roles_file or os.path.join(DATA_DIR, "roles_permissions.json")
        self.users_file = users_file or os.path.join(DATA_DIR, "users.json")
        self.log_file = log_file or os.path.join(DATA_DIR, "audit_log.jsonl")

        raw_roles = self._load_json(self.roles_file, default={"roles": {}})
        self.roles = raw_roles.get("roles", {}) if isinstance(raw_roles, dict) else {}

        raw_users = self._load_json(self.users_file, default=[])
        self.users_list = raw_users if isinstance(raw_users, list) else []
        self.users_map = {u["user_id"]: u for u in self.users_list if "user_id" in u}

    def _load_json(self, path, default):
        if not os.path.exists(path):
            raise FileNotFoundError(f"Configuration file not found: {path}")
        with open(path, "r", encoding="utf-8") as handle:
            content = handle.read().strip()
            if not content:
                return default
            return json.loads(content)

    def _save_users(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.users_file)), exist_ok=True)
        with open(self.users_file, "w", encoding="utf-8") as handle:
            json.dump(self.users_list, handle, indent=2)

    def _compute_hash(self, payload):
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _add_log(self, actor_id, target_user_id, old_role, new_role, reason=""):
        os.makedirs(os.path.dirname(os.path.abspath(self.log_file)), exist_ok=True)
        existing_logs = self.get_logs()
        prev_hash = existing_logs[-1]["entry_hash"] if existing_logs else "0" * 64

        base_record = {
            "actor_id": actor_id,
            "target_user_id": target_user_id,
            "old_role": old_role,
            "new_role": new_role,
            "reason": reason,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "prev_hash": prev_hash,
        }
        entry_hash = self._compute_hash(base_record)
        full_record = dict(base_record, entry_hash=entry_hash)

        needs_leading_newline = False
        if os.path.exists(self.log_file) and os.path.getsize(self.log_file) > 0:
            with open(self.log_file, "rb") as bin_read:
                bin_read.seek(-1, os.SEEK_END)
                if bin_read.read(1) != b"\n":
                    needs_leading_newline = True

        with open(self.log_file, "a", encoding="utf-8") as handle:
            if needs_leading_newline:
                handle.write("\n")
            handle.write(json.dumps(full_record) + "\n")

        return full_record

    def get_logs(self):
        if not os.path.exists(self.log_file):
            return []
        with open(self.log_file, "r", encoding="utf-8") as handle:
            text = handle.read()

        decoder = json.JSONDecoder()
        records = []
        idx = 0
        length = len(text)
        while idx < length:
            while idx < length and text[idx].isspace():
                idx += 1
            if idx >= length:
                break
            obj, next_idx = decoder.raw_decode(text, idx)
            records.append(obj)
            idx = next_idx
        return records

    def verify_audit_chain(self):
        records = self.get_logs()
        expected_prev = "0" * 64
        for index, rec in enumerate(records):
            if rec.get("prev_hash") != expected_prev:
                return False, f"Chain break at record {index}: prev_hash mismatch"
            recorded_hash = rec.get("entry_hash")
            unsigned = {k: v for k, v in rec.items() if k != "entry_hash"}
            if self._compute_hash(unsigned) != recorded_hash:
                return False, f"Tamper detected at record {index}: entry_hash mismatch"
            expected_prev = recorded_hash
        return True, f"Verified {len(records)} audit record(s)"

    def get_users(self):
        enriched = []
        for u in self.users_list:
            role_key = u.get("role", "")
            perms = self.get_role_permissions(role_key)
            enriched.append({
                "user_id": u["user_id"],
                "username": u["username"],
                "email": u["email"],
                "role": role_key,
                "permissions": perms,
            })
        return enriched

    def get_user_role(self, user_id):
        user = self.users_map.get(user_id)
        if not user:
            return None
        return user.get("role")

    def get_role_permissions(self, role_name):
        role_obj = self.roles.get(role_name)
        if not role_obj:
            return []
        return list(role_obj.get("permissions", []))

    def check_permission(self, user_id, permission):
        user = self.users_map.get(user_id)
        if not user:
            return False, f"Unknown user: {user_id}"
        role_name = user.get("role")
        perms = self.get_role_permissions(role_name)
        if permission in perms:
            return True, f"Allowed: {user_id} ({role_name}) has '{permission}'"
        return False, f"Denied: {user_id} ({role_name}) lacks '{permission}'"

    def _count_auditors(self):
        return sum(1 for u in self.users_list if u.get("role") == "auditor")

    def assign_role(self, actor_id, target_user_id, new_role, reason=""):
        if new_role not in self.roles:
            return False, f"Invalid role: '{new_role}'"
        target = self.users_map.get(target_user_id)
        if not target:
            return False, f"Target user not found: '{target_user_id}'"

        old_role = target.get("role")
        if old_role == new_role:
            return False, f"User '{target_user_id}' already holds role '{new_role}'"

        if old_role == "auditor" and new_role != "auditor" and self._count_auditors() <= 1:
            return False, "Security violation: cannot demote the last active auditor"

        target["role"] = new_role
        self._save_users()
        entry = self._add_log(actor_id, target_user_id, old_role, new_role, reason=reason)
        return True, entry

    def bulk_assign_roles(self, actor_id, assignments, reason="Bulk role update"):
        if not isinstance(assignments, list) or not assignments:
            return False, "Assignments list must be a non-empty array"

        simulated_roles = {u["user_id"]: u.get("role") for u in self.users_list}
        seen_targets = set()

        for item in assignments:
            uid = item.get("user_id")
            new_role = item.get("new_role")
            if uid in seen_targets:
                return False, f"Duplicate user in batch: '{uid}'"
            seen_targets.add(uid)
            if uid not in self.users_map:
                return False, f"Target user not found: '{uid}'"
            if new_role not in self.roles:
                return False, f"Invalid role: '{new_role}'"
            if simulated_roles[uid] == new_role:
                return False, f"User '{uid}' already holds role '{new_role}'"
            simulated_roles[uid] = new_role

        if sum(1 for r in simulated_roles.values() if r == "auditor") < 1:
            return False, "Security violation: batch leaves zero active auditors"

        created_entries = []
        for item in assignments:
            uid = item["user_id"]
            new_role = item["new_role"]
            target = self.users_map[uid]
            old_role = target["role"]
            target["role"] = new_role
            entry = self._add_log(actor_id, uid, old_role, new_role, reason=reason)
            created_entries.append(entry)

        self._save_users()
        return True, created_entries

    def export_role_report_csv(self):
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "User_ID",
            "Username",
            "Email",
            "Assigned_Role",
            "Permissions_List",
            "Export_Timestamp_UTC",
        ])
        exported_at = datetime.now(timezone.utc).isoformat()
        for u in self.get_users():
            writer.writerow([
                u["user_id"],
                u["username"],
                u["email"],
                u["role"],
                ";".join(u["permissions"]),
                exported_at,
            ])
        return output.getvalue()