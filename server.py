import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from role_manager import BASE_DIR, DATA_DIR, RolePermissionsManager

FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
}


def create_handler(manager):
    class ComplianceRequestHandler(BaseHTTPRequestHandler):
        def _send_bytes(self, status_code, body_bytes, content_type, head_only=False, extra_headers=None):
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body_bytes)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, HEAD, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if not head_only:
                self.wfile.write(body_bytes)

        def _send_json(self, status_code, payload, head_only=False):
            body = json.dumps(payload, indent=2).encode("utf-8")
            self._send_bytes(status_code, body, "application/json; charset=utf-8", head_only=head_only)

        def _read_json_body(self):
            content_length_raw = self.headers.get("Content-Length", "0")
            try:
                content_length = int(content_length_raw)
            except ValueError:
                return None, "Invalid Content-Length header"

            if content_length <= 0:
                return None, "Empty request body"

            raw = self.rfile.read(content_length)
            if not raw.strip():
                return None, "Empty JSON payload"

            try:
                return json.loads(raw.decode("utf-8")), None
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return None, f"Malformed JSON payload: {exc}"

        def _serve_static(self, rel_path, head_only=False):
            if rel_path in ("", "/"):
                rel_path = "/index.html"
            safe_rel = os.path.normpath(rel_path.lstrip("/"))
            if safe_rel.startswith(".."):
                self._send_json(404, {"error": "Not found"}, head_only=head_only)
                return

            full_path = os.path.join(FRONTEND_DIR, safe_rel)
            if not os.path.isfile(full_path):
                self._send_json(404, {"error": f"Endpoint or asset not found: {rel_path}"}, head_only=head_only)
                return

            ext = os.path.splitext(full_path)[1].lower()
            ctype = CONTENT_TYPES.get(ext, "application/octet-stream")
            with open(full_path, "rb") as handle:
                data = handle.read()
            self._send_bytes(200, data, ctype, head_only=head_only)

        def _route_read(self, head_only=False):
            path = urlparse(self.path).path
            if path == "/health":
                self._send_json(200, {"status": "ok"}, head_only=head_only)
            elif path == "/users":
                self._send_json(200, {"users": manager.get_users()}, head_only=head_only)
            elif path == "/roles":
                self._send_json(200, {"roles": manager.roles}, head_only=head_only)
            elif path == "/logs":
                self._send_json(200, {"logs": manager.get_logs()}, head_only=head_only)
            elif path == "/verify-audit":
                valid, message = manager.verify_audit_chain()
                code = 200 if valid else 409
                self._send_json(code, {"valid": valid, "message": message}, head_only=head_only)
            elif path == "/export-report":
                csv_text = manager.export_role_report_csv().encode("utf-8")
                self._send_bytes(
                    200,
                    csv_text,
                    "text/csv; charset=utf-8",
                    head_only=head_only,
                    extra_headers={"Content-Disposition": 'attachment; filename="roles_snapshot.csv"'},
                )
            else:
                self._serve_static(path, head_only=head_only)

        def do_OPTIONS(self):
            self._send_bytes(200, b"", "text/plain; charset=utf-8", head_only=True)

        def do_HEAD(self):
            self._route_read(head_only=True)

        def do_GET(self):
            self._route_read(head_only=False)

        def do_POST(self):
            path = urlparse(self.path).path
            payload, err = self._read_json_body()
            if err:
                self._send_json(400, {"error": err})
                return

            if path == "/assign-role":
                actor_id = payload.get("actor_id", "admin_ui")
                user_id = payload.get("user_id", "")
                new_role = payload.get("new_role", "")
                reason = payload.get("reason", "Assigned via web UI")
                ok, result = manager.assign_role(actor_id, user_id, new_role, reason=reason)
                if not ok:
                    self._send_json(400, {"error": result})
                    return
                self._send_json(200, {"message": "Role updated", "log_entry": result})

            elif path == "/bulk-assign":
                actor_id = payload.get("actor_id", "admin_ui")
                assignments = payload.get("assignments")
                reason = payload.get("reason", "Bulk assigned via web UI")
                ok, result = manager.bulk_assign_roles(actor_id, assignments, reason=reason)
                if not ok:
                    self._send_json(400, {"error": result})
                    return
                self._send_json(200, {"message": "Bulk roles updated", "log_entries": result})

            else:
                self._send_json(404, {"error": f"Unknown POST endpoint: {path}"})

        def log_message(self, format, *args):
            return

    return ComplianceRequestHandler


def start_server(host=None, port=None, manager=None):
    bind_host = host or os.environ.get("HOST", "127.0.0.1")
    bind_port = int(port if port is not None else os.environ.get("PORT", "8080"))
    mgr = manager or RolePermissionsManager(
        roles_file=os.path.join(DATA_DIR, "roles_permissions.json"),
        users_file=os.path.join(DATA_DIR, "users.json"),
        log_file=os.path.join(DATA_DIR, "audit_log.jsonl"),
    )
    server = ThreadingHTTPServer((bind_host, bind_port), create_handler(mgr))
    print(f"Compliance Role & Permissions Manager running on http://{bind_host}:{bind_port}")
    server.serve_forever()


if __name__ == "__main__":
    start_server()