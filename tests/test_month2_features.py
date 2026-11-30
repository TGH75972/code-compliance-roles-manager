import http.client
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

from fossology_adapter import (
    PLUGIN_DB_ADMIN,
    PLUGIN_DB_READ,
    PLUGIN_DB_WRITE,
    build_fossology_user,
    map_permissions_to_fossology_perm,
)
from role_manager import RolePermissionsManager
from server import create_handler


class TestMonth2Features(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.roles_path = os.path.join(self.tmp_dir.name, "roles_permissions.json")
        self.users_path = os.path.join(self.tmp_dir.name, "users.json")
        self.log_path = os.path.join(self.tmp_dir.name, "audit_log.jsonl")

        with open(self.roles_path, "w", encoding="utf-8") as f:
            json.dump({
                "roles": {
                    "reviewer": {"permissions": ["read_findings", "add_comments"]},
                    "approver": {"permissions": ["read_findings", "approve_decision"]},
                    "auditor": {"permissions": ["read_findings", "view_audit_log"]},
                }
            }, f)

        with open(self.users_path, "w", encoding="utf-8") as f:
            json.dump([
                {"user_id": "usr_001", "username": "u1", "email": "u1@example.com", "role": "reviewer"},
                {"user_id": "usr_002", "username": "u2", "email": "u2@example.com", "role": "reviewer"},
                {"user_id": "usr_003", "username": "u3", "email": "u3@example.com", "role": "auditor"},
            ], f)

        self.mgr = RolePermissionsManager(self.roles_path, self.users_path, self.log_path)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_hash_chain_and_tamper_detection(self):
        self.mgr.assign_role("admin", "usr_001", "approver")
        self.mgr.assign_role("admin", "usr_002", "approver")

        valid, _ = self.mgr.verify_audit_chain()
        self.assertTrue(valid)

        with open(self.log_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        tampered = json.loads(lines[0])
        tampered["new_role"] = "auditor"
        lines[0] = json.dumps(tampered) + "\n"
        with open(self.log_path, "w", encoding="utf-8") as f:
            f.writelines(lines)

        valid_after, msg = self.mgr.verify_audit_chain()
        self.assertFalse(valid_after)
        self.assertIn("Tamper detected", msg)

    def test_raw_decode_and_missing_trailing_newline(self):
        self.mgr.assign_role("admin", "usr_001", "approver")
        with open(self.log_path, "rb") as f:
            raw = f.read().rstrip(b"\n")
        with open(self.log_path, "wb") as f:
            f.write(raw)

        self.mgr.assign_role("admin", "usr_002", "approver")
        logs = self.mgr.get_logs()
        self.assertEqual(len(logs), 2)
        valid, _ = self.mgr.verify_audit_chain()
        self.assertTrue(valid)

    def test_bulk_assign_atomic_rollback(self):
        ok, _ = self.mgr.bulk_assign_roles(
            "admin",
            [
                {"user_id": "usr_001", "new_role": "approver"},
                {"user_id": "usr_002", "new_role": "invalid_role"},
            ],
        )
        self.assertFalse(ok)
        self.assertEqual(self.mgr.get_user_role("usr_001"), "reviewer")
        self.assertEqual(len(self.mgr.get_logs()), 0)

        ok_good, entries = self.mgr.bulk_assign_roles(
            "admin",
            [
                {"user_id": "usr_001", "new_role": "approver"},
                {"user_id": "usr_002", "new_role": "approver"},
            ],
        )
        self.assertTrue(ok_good)
        self.assertEqual(len(entries), 2)

    def test_fossology_adapter_mapping(self):
        self.assertEqual(map_permissions_to_fossology_perm(["read_findings"]), PLUGIN_DB_READ)
        self.assertEqual(map_permissions_to_fossology_perm(["read_findings", "add_comments"]), PLUGIN_DB_WRITE)
        self.assertEqual(map_permissions_to_fossology_perm(["read_findings", "approve_decision"]), PLUGIN_DB_ADMIN)

        mapped = build_fossology_user(
            {"user_id": "usr_002", "username": "legal_approver", "email": "a@b.com"},
            ["read_findings", "approve_decision"],
        )
        self.assertEqual(mapped["user_pk"], 2)
        self.assertEqual(mapped["fossology_flag"], "PLUGIN_DB_ADMIN")

    def test_http_head_and_error_codes(self):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), create_handler(self.mgr))
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()

        try:
            conn = http.client.HTTPConnection("127.0.0.1", port)
            conn.request("HEAD", "/users")
            res = conn.getresponse()
            body = res.read()
            self.assertEqual(res.status, 200)
            self.assertEqual(body, b"")

            conn.request("POST", "/assign-role", body="", headers={"Content-Length": "0"})
            res_empty = conn.getresponse()
            res_empty.read()
            self.assertEqual(res_empty.status, 400)

            conn.request("POST", "/assign-role", body="{bad json", headers={"Content-Length": "9"})
            res_bad = conn.getresponse()
            res_bad.read()
            self.assertEqual(res_bad.status, 400)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()