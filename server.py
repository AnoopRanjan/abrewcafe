"""A Brew Cafe HTTP server: serves static HTML/CSS/JS app + persists registered users in data/registered_users.json."""

from __future__ import annotations
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import threading
from datetime import datetime
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT_DIR = Path(__file__).resolve().parent
DATA_DIR = ROOT_DIR / "data"
USERS_JSON_PATH = DATA_DIR / "registered_users.json"

# Opaque 10,000-round salted SHA-256 digests (no plaintext credentials stored or disclosed)
ENCRYPTED_ADMIN_CRED = {
    "salt": "89ceb6c974eba9edc4c788219381497c",
    "userHash": "069b814742c6b4a6d6cea4e5e32eebf8825bbda1f7cd26889d69964cff806aa4",
    "passHash": "159b21db14a8b034d09eb31b2c69123ee7d051b9d5d9f2bf98f1a06820982856",
}

_FILE_LOCK = threading.Lock()
_ADMIN_SESSIONS: set[str] = set()
_FAILED_ADMIN_ATTEMPTS: dict[str, list[float]] = {}


def iter_hash(secret: str, salt: str, rounds: int = 10000) -> str:
    acc = hashlib.sha256(f"{salt}::{secret}::abrewcafe_v3".encode("utf-8")).hexdigest()
    for i in range(rounds):
        acc = hashlib.sha256(f"{acc}:{salt}:{i}".encode("utf-8")).hexdigest()
    return acc


def sanitize_text(val: object, max_len: int = 240) -> str:
    if val is None:
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(val)).strip()
    return cleaned[:max_len]


def is_valid_phone(phone: str) -> bool:
    digits = re.sub(r"\D", "", phone)
    return bool(re.match(r"^[0-9+\-\s()]{7,18}$", phone)) and 8 <= len(digits) <= 15


def load_users_json() -> list[dict]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with _FILE_LOCK:
        if not USERS_JSON_PATH.exists():
            USERS_JSON_PATH.write_text('{"users": []}\n', encoding="utf-8")
            return []
        try:
            raw = json.loads(USERS_JSON_PATH.read_text(encoding="utf-8"))
            users = raw.get("users", []) if isinstance(raw, dict) else []
            return users if isinstance(users, list) else []
        except Exception:
            return []


def save_users_json(users: list[dict]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with _FILE_LOCK:
        tmp = USERS_JSON_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps({"users": users}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, USERS_JSON_PATH)


def safe_user_view(u: dict) -> dict:
    return {
        "id": u.get("id"),
        "name": u.get("name", ""),
        "phone": u.get("phone", ""),
        "email": u.get("email", ""),
        "defaultAddress": u.get("defaultAddress", ""),
        "registeredAt": u.get("registeredAt", ""),
    }


class ABrewHandler(BaseHTTPRequestHandler):
    server_version = "ABrewCafe/1.0"

    def log_message(self, format: str, *args) -> None:
        # Keep console logs clean and avoid logging request bodies/tokens
        pass

    def _send_json(self, status: int, payload: dict | list, extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > 65536:
            return None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _is_admin_authed(self) -> bool:
        cookie_hdr = self.headers.get("Cookie", "")
        if not cookie_hdr:
            return False
        c = cookies.SimpleCookie()
        try:
            c.load(cookie_hdr)
        except Exception:
            return False
        morsel = c.get("abrew_admin_sid")
        if not morsel:
            return False
        return morsel.value in _ADMIN_SESSIONS

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/users":
            if not self._is_admin_authed():
                return self._send_json(401, {"error": "Admin authentication required."})
            users = [safe_user_view(u) for u in load_users_json()]
            return self._send_json(200, {"users": users, "file": "data/registered_users.json"})

        if path == "/api/users/export.json":
            if not self._is_admin_authed():
                return self._send_json(401, {"error": "Admin authentication required."})
            users = [safe_user_view(u) for u in load_users_json()]
            body = json.dumps({"users": users}, indent=2, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", "attachment; filename=registered_users.json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/health":
            users = load_users_json()
            return self._send_json(200, {"status": "ok", "registered_users": len(users)})

        # Static file serving (prevent path traversal & block /data/ direct download)
        rel = "index.html" if path == "/" else path.lstrip("/")
        if rel.startswith("data/") or rel == "server.py" or ".." in rel:
            self.send_error(403, "Forbidden")
            return

        target = (ROOT_DIR / rel).resolve()
        try:
            target.relative_to(ROOT_DIR)
        except ValueError:
            self.send_error(403, "Forbidden")
            return

        if not target.exists() or not target.is_file():
            self.send_error(404, "Not Found")
            return

        ctype, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()
        if body is None:
            return self._send_json(400, {"error": "Invalid JSON body."})

        if path == "/api/users/register":
            name = sanitize_text(body.get("name"), 80)
            phone = sanitize_text(body.get("phone"), 20)
            email = sanitize_text(body.get("email"), 120).lower()
            address = sanitize_text(body.get("defaultAddress"), 260)
            pw = str(body.get("password") or "")

            if len(name) < 2:
                return self._send_json(400, {"error": "Name must be at least 2 characters."})
            if not is_valid_phone(phone):
                return self._send_json(400, {"error": "Please enter a valid 8-15 digit phone number."})
            if "@" not in email or "." not in email:
                return self._send_json(400, {"error": "Please enter a valid email address."})
            if len(pw) < 8:
                return self._send_json(400, {"error": "Passphrase must be at least 8 characters."})

            users = load_users_json()
            if any(u.get("email") == email for u in users):
                return self._send_json(409, {"error": "Email already registered."})

            salt = secrets.token_hex(12)
            now_str = datetime.now().strftime("%Y-%m-%d %I:%M %p")
            new_user = {
                "id": int(datetime.now().timestamp() * 1000),
                "name": name,
                "phone": phone,
                "email": email,
                "defaultAddress": address,
                "salt": salt,
                "pwHash": iter_hash(pw, salt, 10000),
                "registeredAt": now_str,
            }
            users.append(new_user)
            save_users_json(users)
            return self._send_json(201, {"ok": True, "user": safe_user_view(new_user)})

        if path == "/api/users/login":
            email = sanitize_text(body.get("email"), 120).lower()
            pw = str(body.get("password") or "")
            users = load_users_json()
            found = next((u for u in users if u.get("email") == email), None)
            if not found:
                return self._send_json(401, {"error": "Invalid email or passphrase."})
            computed = iter_hash(pw, found.get("salt", ""), 10000)
            if not hmac.compare_digest(computed, found.get("pwHash", "")):
                return self._send_json(401, {"error": "Invalid email or passphrase."})
            return self._send_json(200, {"ok": True, "user": safe_user_view(found)})

        if path == "/api/admin/login":
            ip = self.client_address[0] if self.client_address else "127.0.0.1"
            now_ts = datetime.now().timestamp()
            fails = [t for t in _FAILED_ADMIN_ATTEMPTS.get(ip, []) if now_ts - t < 300]
            _FAILED_ADMIN_ATTEMPTS[ip] = fails
            if len(fails) >= 5:
                return self._send_json(429, {"error": "Too many failed attempts. Please wait 5 minutes."})

            email = sanitize_text(body.get("email"), 120).lower()
            pw = str(body.get("password") or "")
            u_ok = hmac.compare_digest(iter_hash(email, ENCRYPTED_ADMIN_CRED["salt"]), ENCRYPTED_ADMIN_CRED["userHash"])
            p_ok = hmac.compare_digest(iter_hash(pw, ENCRYPTED_ADMIN_CRED["salt"]), ENCRYPTED_ADMIN_CRED["passHash"])
            if u_ok and p_ok:
                sid = secrets.token_urlsafe(32)
                _ADMIN_SESSIONS.add(sid)
                _FAILED_ADMIN_ATTEMPTS[ip] = []
                cookie_val = f"abrew_admin_sid={sid}; HttpOnly; SameSite=Lax; Path=/"
                return self._send_json(200, {"ok": True}, {"Set-Cookie": cookie_val})

            fails.append(now_ts)
            _FAILED_ADMIN_ATTEMPTS[ip] = fails
            return self._send_json(401, {"error": "Invalid admin credentials."})

        if path == "/api/admin/logout":
            cookie_hdr = self.headers.get("Cookie", "")
            c = cookies.SimpleCookie()
            try:
                c.load(cookie_hdr)
                m = c.get("abrew_admin_sid")
                if m and m.value in _ADMIN_SESSIONS:
                    _ADMIN_SESSIONS.discard(m.value)
            except Exception:
                pass
            return self._send_json(
                200,
                {"ok": True},
                {"Set-Cookie": "abrew_admin_sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"},
            )

        self.send_error(404, "Not Found")


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", 5000), ABrewHandler)
    print("A Brew Cafe Server running on http://127.0.0.1:5000 (Users JSON: data/registered_users.json)")
    srv.serve_forever()
