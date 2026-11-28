import hashlib
import json
import os
from datetime import datetime, timezone


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INITIAL_HASH = "0" * 64


class RolePermissionsManager:
    def __init__(
        self,
        roles_file=None,
        users_file=None,
        log_file=None,
    ):
        self.roles_file = roles_file or os.path.join(BASE_DIR, "data", "roles_permissions.json")
        self.users_file = users_file or os.path.join(BASE_DIR, "data", "users.json")
        self.log_file = log_file or os.path.join(BASE_DIR, "data", "audit_log.jsonl")
        self.roles = self._read_json(self.roles_file).get("roles", {})
        self.users = self._read_json(self.users_file).get("users", [])
        self.users_by_id = {person["user_id"]: person for person in self.users}

    def _read_json(self, path):
        if not os.path.exists(path):
            raise FileNotFoundError(f"Missing file: {path}")
        with open(path, "r", encoding="utf-8") as file:
            raw = file.read().strip()
            if not raw:
                raise ValueError(f"Empty file: {path}")
            return json.loads(raw)

    def _write_users(self):
        folder = os.path.dirname(self.users_file)
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(self.users_file, "w", encoding="utf-8") as file:
            json.dump({"users": self.users}, file, indent=2)

    def _make_hash(self, data):
        text = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def _last_hash(self):
        items = self.get_logs()
        if not items:
            return INITIAL_HASH
        return items[-1].get("entry_hash", INITIAL_HASH)

    def _add_log(self, actor_id, target_user_id, old_role, new_role):
        folder = os.path.dirname(self.log_file)
        if folder:
            os.makedirs(folder, exist_ok=True)

        prev_hash = self._last_hash()
        entry = {
            "actor_id": actor_id,
            "target_user_id": target_user_id,
            "old_role": old_role,
            "new_role": new_role,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "prev_hash": prev_hash,
        }
        entry["entry_hash"] = self._make_hash(entry)

        prefix = ""
        if os.path.exists(self.log_file) and os.path.getsize(self.log_file) > 0:
            with open(self.log_file, "rb") as check_file:
                check_file.seek(-1, os.SEEK_END)
                if check_file.read(1) != b"\n":
                    prefix = "\n"

        with open(self.log_file, "a", encoding="utf-8") as file:
            file.write(prefix + json.dumps(entry) + "\n")

        return entry

    def get_logs(self):
        if not os.path.exists(self.log_file):
            return []
        with open(self.log_file, "r", encoding="utf-8") as file:
            raw = file.read().strip()
        if not raw:
            return []

        decoder = json.JSONDecoder()
        items = []
        pos = 0
        length = len(raw)

        while pos < length:
            while pos < length and raw[pos].isspace():
                pos += 1
            if pos >= length:
                break
            obj, next_pos = decoder.raw_decode(raw, pos)
            items.append(obj)
            pos = next_pos

        return items

    def check_chain(self):
        items = self.get_logs()
        expected_prev = INITIAL_HASH

        for index, item in enumerate(items):
            saved_hash = item.get("entry_hash")
            prev_hash = item.get("prev_hash")

            if prev_hash != expected_prev:
                return False, f"Chain break at record {index}"

            body = {key: val for key, val in item.items() if key != "entry_hash"}
            if self._make_hash(body) != saved_hash:
                return False, f"Hash mismatch at record {index}"

            expected_prev = saved_hash

        return True, f"Checked {len(items)} records"

    def get_user_role(self, user_id):
        person = self.users_by_id.get(user_id)
        if not person:
            return None, "User not found"
        return person.get("role"), "Success"

    def get_role_permissions(self, role_name):
        role_info = self.roles.get(role_name)
        if not role_info:
            return None, f"Role '{role_name}' does not exist"
        return role_info.get("permissions", []), "Success"

    def check_permission(self, user_id, perm_name):
        role_name, msg = self.get_user_role(user_id)
        if not role_name:
            return False, msg

        perms, _ = self.get_role_permissions(role_name)
        if perm_name in (perms or []):
            return True, f"Allowed for role '{role_name}'"
        return False, f"Denied for role '{role_name}'"

    def _auditor_count(self):
        return sum(1 for person in self.users if person.get("role") == "auditor")

    def _can_change(self, target_user_id, new_role, auditors_left):
        if new_role not in self.roles:
            return False, f"Invalid role: '{new_role}'"
        person = self.users_by_id.get(target_user_id)
        if not person:
            return False, f"User '{target_user_id}' not found"

        if person.get("role") == "auditor" and new_role != "auditor":
            if auditors_left - 1 < 1:
                return False, "Cannot demote the last auditor"
        return True, "Ok"

    def assign_role(self, actor_id, target_user_id, new_role, save=True):
        allowed, reason = self._can_change(target_user_id, new_role, self._auditor_count())
        if not allowed:
            return False, reason

        person = self.users_by_id[target_user_id]
        old_role = person["role"]
        person["role"] = new_role

        if save:
            self._write_users()

        return True, self._add_log(actor_id, target_user_id, old_role, new_role)

    def bulk_assign(self, actor_id, updates):
        if not updates:
            return False, "No updates given"

        current_roles = {person["user_id"]: person["role"] for person in self.users}
        auditors_left = self._auditor_count()

        for row in updates:
            uid = row.get("user_id")
            new_role = row.get("role")
            allowed, reason = self._can_change(uid, new_role, auditors_left)
            if not allowed:
                return False, f"Rolled back: {reason}"
            if current_roles[uid] == "auditor" and new_role != "auditor":
                auditors_left -= 1
            elif current_roles[uid] != "auditor" and new_role == "auditor":
                auditors_left += 1

        written = []
        for row in updates:
            uid = row["user_id"]
            new_role = row["role"]
            old_role = self.users_by_id[uid]["role"]
            self.users_by_id[uid]["role"] = new_role
            written.append(self._add_log(actor_id, uid, old_role, new_role))

        self._write_users()
        return True, written