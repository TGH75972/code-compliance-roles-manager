import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from role_manager import RolePermissionsManager


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")
DATA_DIR = os.path.join(BASE_DIR, "data")

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
}


class Handler(BaseHTTPRequestHandler):
    manager = None

    def _send(self, code, data):
        raw = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, filepath):
        if not os.path.isfile(filepath):
            self._send(404, {"error": "Not found"})
            return
        ext = os.path.splitext(filepath)[1].lower()
        ctype = CONTENT_TYPES.get(ext, "application/octet-stream")
        with open(filepath, "rb") as f:
            raw = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self):
        size = int(self.headers.get("Content-Length", 0))
        if size == 0:
            return {}
        return json.loads(self.rfile.read(size).decode("utf-8"))

    def do_HEAD(self):
        route = self.path.split("?", 1)[0]
        if route in ("/", "/styles.css", "/app.js", "/index.html"):
            filename = "index.html" if route == "/" else os.path.basename(route)
            filepath = os.path.join(FRONTEND_DIR, filename)
            if not os.path.isfile(filepath):
                self.send_response(404)
                self.end_headers()
                return
            ext = os.path.splitext(filepath)[1].lower()
            ctype = CONTENT_TYPES.get(ext, "application/octet-stream")
            size = os.path.getsize(filepath)
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(size))
            self.end_headers()
        elif route in ("/users", "/logs", "/verify-audit"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        route = self.path.split("?", 1)[0]
        if route == "/":
            self._send_file(os.path.join(FRONTEND_DIR, "index.html"))
        elif route in ("/styles.css", "/app.js", "/index.html"):
            safe_name = os.path.basename(route)
            self._send_file(os.path.join(FRONTEND_DIR, safe_name))
        elif route == "/users":
            self._send(200, {"users": self.manager.users})
        elif route == "/logs":
            self._send(200, {"logs": self.manager.get_logs()})
        elif route == "/verify-audit":
            ok, info = self.manager.check_chain()
            self._send(200 if ok else 409, {"valid": ok, "detail": info})
        else:
            self._send(404, {"error": "Not found"})

    def do_POST(self):
        route = self.path.split("?", 1)[0]
        try:
            body = self._read_body()
        except json.JSONDecodeError:
            self._send(400, {"error": "Bad JSON"})
            return

        if route == "/assign-role":
            ok, out = self.manager.assign_role(
                body.get("actor_id", "admin_ui"),
                body.get("target_user_id", ""),
                body.get("new_role", ""),
            )
            self._send(200 if ok else 400, {"success": ok, "result": out})
        elif route == "/bulk-assign":
            ok, out = self.manager.bulk_assign(
                body.get("actor_id", "admin_ui"),
                body.get("updates", []),
            )
            self._send(200 if ok else 400, {"success": ok, "result": out})
        else:
            self._send(404, {"error": "Not found"})


def start_server(host="0.0.0.0", port=8080):
    Handler.manager = RolePermissionsManager(
        roles_file=os.path.join(DATA_DIR, "roles_permissions.json"),
        users_file=os.path.join(DATA_DIR, "users.json"),
        log_file=os.path.join(DATA_DIR, "audit_log.jsonl"),
    )
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"Server running on http://{host}:{port}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    start_server(host=host, port=port)