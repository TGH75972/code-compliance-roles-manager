import json
import os
import tempfile
import unittest
from fossology_adapter import build_fossology_user, to_fossology_flag
from role_manager import RolePermissionsManager


class TestMonth2(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.roles_path = os.path.join(self.temp_dir.name, "roles.json")
        self.users_path = os.path.join(self.temp_dir.name, "users.json")
        self.log_path = os.path.join(self.temp_dir.name, "audit_log.jsonl")

        with open(self.roles_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "roles": {
                        "reviewer": {"permissions": ["read_findings", "examine_license"]},
                        "approver": {"permissions": ["read_findings", "sign_off_clearance", "approve_decision"]},
                        "auditor": {"permissions": ["read_findings", "view_audit_log"]},
                    }
                },
                f,
            )

        with open(self.users_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "users": [
                        {"user_id": "u1", "username": "alice", "email": "a@example.com", "role": "reviewer"},
                        {"user_id": "u2", "username": "bob", "email": "b@example.com", "role": "reviewer"},
                        {"user_id": "u3", "username": "cara", "email": "c@example.com", "role": "auditor"},
                    ]
                },
                f,
            )

        self.mgr = RolePermissionsManager(self.roles_path, self.users_path, self.log_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_chain_check_and_tamper(self):
        ok1, _ = self.mgr.assign_role("admin", "u1", "approver")
        ok2, _ = self.mgr.assign_role("admin", "u2", "approver")
        self.assertTrue(ok1 and ok2)

        valid, _ = self.mgr.check_chain()
        self.assertTrue(valid)

        with open(self.log_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        row = json.loads(lines[0])
        row["new_role"] = "auditor"
        lines[0] = json.dumps(row) + "\n"

        with open(self.log_path, "w", encoding="utf-8") as f:
            f.writelines(lines)

        valid_after, _ = self.mgr.check_chain()
        self.assertFalse(valid_after)

    def test_bulk_assign_rollback(self):
        ok, _ = self.mgr.bulk_assign(
            "admin",
            [
                {"user_id": "u1", "role": "approver"},
                {"user_id": "u2", "role": "fake_role"},
            ],
        )
        self.assertFalse(ok)
        self.assertEqual(self.mgr.users_by_id["u1"]["role"], "reviewer")
        self.assertEqual(len(self.mgr.get_logs()), 0)

    def test_fossology_mapping(self):
        flag = to_fossology_flag(["read_findings", "approve_decision"])
        self.assertEqual(flag, "PLUGIN_DB_ADMIN")

        mapped_user = build_fossology_user(
            {"user_id": "u1", "username": "alice", "email": "a@example.com", "role": "reviewer"},
            ["read_findings", "examine_license"],
        )
        self.assertEqual(mapped_user["fossology_flag"], "PLUGIN_DB_READ")


if __name__ == "__main__":
    unittest.main()