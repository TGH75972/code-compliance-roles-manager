import json
import os
import tempfile
import unittest

from role_manager import RolePermissionsManager


class TestMilestone1RBAC(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.roles_path = os.path.join(self.tmp_dir.name, "roles_permissions.json")
        self.users_path = os.path.join(self.tmp_dir.name, "users.json")
        self.log_path = os.path.join(self.tmp_dir.name, "audit_log.jsonl")

        with open(self.roles_path, "w", encoding="utf-8") as f:
            json.dump({
                "roles": {
                    "reviewer": {"permissions": ["read_findings", "examine_license", "add_comments"]},
                    "approver": {"permissions": ["read_findings", "sign_off_clearance", "approve_decision"]},
                    "auditor": {"permissions": ["read_findings", "view_audit_log", "export_reports"]},
                }
            }, f)

        with open(self.users_path, "w", encoding="utf-8") as f:
            json.dump([
                {"user_id": "usr_001", "username": "alice", "email": "alice@example.com", "role": "reviewer"},
                {"user_id": "usr_002", "username": "bob", "email": "bob@example.com", "role": "approver"},
                {"user_id": "usr_003", "username": "carol", "email": "carol@example.com", "role": "auditor"},
            ], f)

        self.mgr = RolePermissionsManager(self.roles_path, self.users_path, self.log_path)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_roles_loaded(self):
        self.assertEqual(set(self.mgr.roles.keys()), {"reviewer", "approver", "auditor"})

    def test_permission_checks(self):
        allowed, _ = self.mgr.check_permission("usr_001", "read_findings")
        denied, _ = self.mgr.check_permission("usr_001", "approve_decision")
        unknown, _ = self.mgr.check_permission("usr_999", "read_findings")
        self.assertTrue(allowed)
        self.assertFalse(denied)
        self.assertFalse(unknown)

    def test_valid_and_invalid_role_assignment(self):
        bad_ok, _ = self.mgr.assign_role("admin", "usr_001", "super_admin")
        self.assertFalse(bad_ok)

        dup_ok, _ = self.mgr.assign_role("admin", "usr_001", "reviewer")
        self.assertFalse(dup_ok)

        ok, entry = self.mgr.assign_role("admin", "usr_001", "approver", reason="Promoted")
        self.assertTrue(ok)
        self.assertEqual(self.mgr.get_user_role("usr_001"), "approver")
        self.assertEqual(entry["old_role"], "reviewer")
        self.assertEqual(entry["new_role"], "approver")

    def test_last_auditor_protection(self):
        ok, msg = self.mgr.assign_role("admin", "usr_003", "reviewer")
        self.assertFalse(ok)
        self.assertIn("last active auditor", msg)


if __name__ == "__main__":
    unittest.main()