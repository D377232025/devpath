import hashlib
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import sys
from datetime import datetime, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse


BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "var" / "app-instance" / "workspace.db"
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    tech_stack TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Planning',
    color TEXT NOT NULL DEFAULT 'violet',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ideas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    tag TEXT NOT NULL DEFAULT 'Product',
    status TEXT NOT NULL DEFAULT 'Inbox',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    language TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'Note',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'To do',
    priority TEXT NOT NULL DEFAULT 'Medium',
    due_date TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

RESOURCE_CONFIG = {
    "projects": {
        "fields": {
            "title": ("Project name", 120),
            "description": ("Description", 2000),
            "tech_stack": ("Technologies", 240),
            "status": ("Status", 30),
            "color": ("Color", 20),
        },
        "defaults": {"description": "", "tech_stack": "", "status": "Planning", "color": "violet"},
        "choices": {"status": {"Planning", "In progress", "On hold", "Completed"},
                    "color": {"violet", "blue", "green", "orange"}},
        "activity": "project",
    },
    "ideas": {
        "fields": {
            "title": ("Idea title", 120),
            "description": ("Description", 2000),
            "tag": ("Category", 40),
            "status": ("Status", 30),
        },
        "defaults": {"description": "", "tag": "Product", "status": "Inbox"},
        "choices": {"status": {"Inbox", "Exploring", "Planned"}},
        "activity": "idea",
    },
    "notes": {
        "fields": {
            "title": ("Note title", 120),
            "content": ("Content", 12000),
            "language": ("Language", 40),
            "kind": ("Type", 20),
        },
        "defaults": {"content": "", "language": "", "kind": "Note"},
        "choices": {"kind": {"Note", "Snippet"}},
        "activity": "note",
    },
    "tasks": {
        "fields": {
            "title": ("Task title", 180),
            "status": ("Status", 20),
            "priority": ("Priority", 20),
            "due_date": ("Due date", 10),
        },
        "defaults": {"status": "To do", "priority": "Medium", "due_date": ""},
        "choices": {"status": {"To do", "In progress", "Done"},
                    "priority": {"Low", "Medium", "High"}},
        "activity": "task",
    },
}

SESSIONS = {}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect_db():
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def init_db():
    db = connect_db()
    try:
        db.executescript(SCHEMA)
        db.commit()
    finally:
        db.close()


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600000)
    return "pbkdf2:sha256:600000$" + salt.hex() + "$" + digest.hex()


def check_password_hash(stored, password):
    try:
        method, salt_hex, digest_hex = stored.rsplit("$", 2)
        if method.startswith("pbkdf2:"):
            algorithm, iterations = method.split(":")[1], int(method.split(":")[2])
            salt = bytes.fromhex(salt_hex)
            candidate = hashlib.pbkdf2_hmac(algorithm, password.encode("utf-8"), salt, iterations)
            return secrets.compare_digest(candidate.hex(), digest_hex)
        elif method.startswith("scrypt:"):
            parts = method.split(":")
            n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
            salt = bytes.fromhex(salt_hex)
            candidate = hashlib.scrypt(
                password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=64
            )
            return secrets.compare_digest(candidate.hex(), digest_hex)
        else:
            return False
    except (ValueError, TypeError, AttributeError):
        return False


def row_dict(row):
    return dict(row) if row is not None else None


def validate_resource(resource, data, db, user_id, existing=None):
    config = RESOURCE_CONFIG[resource]
    result = dict(existing or {})
    for field, (label, max_length) in config["fields"].items():
        if field in data:
            value = data[field]
            if not isinstance(value, str):
                return None, f"{label} must be text."
            value = value.strip()
            if len(value) > max_length:
                return None, f"{label} must be {max_length} characters or fewer."
            if field == "title" and not value:
                return None, f"{label} is required."
            if value and field in config["choices"] and value not in config["choices"][field]:
                return None, f"Choose a valid {label.lower()}."
            result[field] = value
        elif field not in result:
            result[field] = config["defaults"].get(field, "")

    if resource in {"notes", "tasks"}:
        if "project_id" in data:
            project_id = data["project_id"]
            if project_id in (None, ""):
                result["project_id"] = None
            else:
                try:
                    project_id = int(project_id)
                except (TypeError, ValueError):
                    return None, "Choose a valid project."
                project = db.execute(
                    "SELECT id FROM projects WHERE id = ? AND user_id = ?", (project_id, user_id)
                ).fetchone()
                if project is None:
                    return None, "That project could not be found."
                result["project_id"] = project_id
        elif "project_id" not in result:
            result["project_id"] = None

    if resource == "notes" and result.get("kind") == "Snippet" and not result.get("language"):
        return None, "Choose a language for your snippet."
    if resource == "tasks" and result.get("due_date"):
        try:
            datetime.strptime(result["due_date"], "%Y-%m-%d")
        except ValueError:
            return None, "Enter a valid due date."
    return result, None


class DevpathHandler(BaseHTTPRequestHandler):
    server_version = "Devpath/1.0"

    def log_message(self, format, *args):
        sys.stderr.write("%s - - [%s] %s\n" % (
            self.address_string(),
            self.log_date_time_string(),
            format % args,
        ))

    def cookies(self):
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        return cookie

    def session_id(self):
        return self.cookies().get("devpath_session")

    def session(self):
        cookie = self.session_id()
        if cookie is None:
            return None
        return SESSIONS.get(cookie.value)

    def set_session_cookie(self, sid):
        self.send_header("Set-Cookie",
                         f"devpath_session={sid}; Path=/; HttpOnly; SameSite=Lax")

    def clear_session_cookie(self):
        self.send_header("Set-Cookie",
                         "devpath_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")

    def json_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 2_000_000:
                return None
            data = json.loads(self.rfile.read(length).decode("utf-8")) if length else None
            return data if isinstance(data, dict) else None
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path):
        try:
            data = path.read_bytes()
        except (FileNotFoundError, IsADirectoryError):
            self.send_json(404, {"error": "Not found."})
            return
        content_type = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def user_id(self):
        session = self.session()
        return session.get("user_id") if session else None

    def require_login(self):
        user_id = self.user_id()
        if user_id is None:
            self.send_json(401, {"error": "Please sign in to continue."})
            return None
        return user_id

    def require_csrf(self):
        session = self.session()
        token = self.headers.get("X-CSRF-Token", "")
        if not session or not token or not secrets.compare_digest(
            token, session.get("csrf_token", "")
        ):
            self.send_json(403, {"error": "Your session expired. Refresh the page and try again."})
            return False
        return True

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/" or path == "/index.html":
            self.send_file(BASE_DIR / "templates" / "index.html")
            return
        if path.startswith("/static/"):
            relative = path[len("/static/"):].replace("/", os.sep)
            file_path = (BASE_DIR / "static" / relative).resolve()
            if BASE_DIR.resolve() not in file_path.parents:
                self.send_json(404, {"error": "Not found."})
            else:
                self.send_file(file_path)
            return
        if path == "/api/csrf":
            session = self.session()
            if session is None:
                sid = secrets.token_urlsafe(32)
                session = {"csrf_token": secrets.token_urlsafe(32)}
                SESSIONS[sid] = session
                self.send_json_with_cookie(200, {"token": session["csrf_token"]}, sid)
            else:
                if "csrf_token" not in session:
                    session["csrf_token"] = secrets.token_urlsafe(32)
                self.send_json(200, {"token": session["csrf_token"]})
            return
        if path == "/api/me":
            self.handle_me()
            return
        if path == "/api/dashboard":
            self.handle_dashboard()
            return
        match = re.fullmatch(r"/api/(projects|ideas|notes|tasks)", path)
        if match:
            self.handle_list(match.group(1))
            return
        self.send_json(404, {"error": "Not found."})

    def send_json_with_cookie(self, status, payload, sid):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.set_session_cookie(sid)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        path = urlparse(self.path).path
        if not self.require_csrf():
            return
        if path == "/api/register":
            self.handle_register()
        elif path == "/api/login":
            self.handle_login()
        elif path == "/api/logout":
            if self.require_login() is not None:
                cookie = self.session_id()
                if cookie:
                    SESSIONS.pop(cookie.value, None)
                self.send_json_cleared(200, {"ok": True})
        else:
            match = re.fullmatch(r"/api/(projects|ideas|notes|tasks)", path)
            if match:
                self.handle_create(match.group(1))
            else:
                self.send_json(404, {"error": "That section could not be found."})

    def send_json_cleared(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.clear_session_cookie()
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        if not self.require_csrf():
            return
        match = re.fullmatch(r"/api/(projects|ideas|notes|tasks)/([1-9][0-9]*)", urlparse(self.path).path)
        if match:
            self.handle_update(match.group(1), int(match.group(2)))
        else:
            self.send_json(404, {"error": "That section could not be found."})

    def do_DELETE(self):
        if not self.require_csrf():
            return
        match = re.fullmatch(r"/api/(projects|ideas|notes|tasks)/([1-9][0-9]*)", urlparse(self.path).path)
        if match:
            self.handle_delete(match.group(1), int(match.group(2)))
        else:
            self.send_json(404, {"error": "That section could not be found."})

    def handle_register(self):
        data = self.json_body()
        if data is None:
            self.send_json(400, {"error": "Send a JSON object."})
            return
        name = data.get("name", "")
        email = data.get("email", "")
        password = data.get("password", "")
        if not all(isinstance(value, str) for value in (name, email, password)):
            self.send_json(400, {"error": "Enter a name, email address, and password."})
            return
        name, email = name.strip(), email.strip().lower()
        if not name or len(name) > 80:
            self.send_json(400, {"error": "Name is required and must be 80 characters or fewer."})
            return
        if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            self.send_json(400, {"error": "Enter a valid email address."})
            return
        if len(password) < 8 or len(password) > 256:
            self.send_json(400, {"error": "Password must be between 8 and 256 characters."})
            return
        db = connect_db()
        try:
            cursor = db.execute(
                "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (name, email, hash_password(password), now()),
            )
            db.commit()
        except sqlite3.IntegrityError:
            db.close()
            self.send_json(409, {"error": "An account with that email already exists."})
            return
        sid = secrets.token_urlsafe(32)
        SESSIONS[sid] = {"user_id": cursor.lastrowid, "csrf_token": secrets.token_urlsafe(32)}
        db.close()
        self.send_json_with_cookie(
            201,
            {"user": {"id": cursor.lastrowid, "name": name, "email": email}},
            sid,
        )

    def handle_login(self):
        data = self.json_body()
        if data is None:
            self.send_json(400, {"error": "Send a JSON object."})
            return
        email, password = data.get("email", ""), data.get("password", "")
        if not isinstance(email, str) or not isinstance(password, str):
            self.send_json(400, {"error": "Enter your email and password."})
            return
        db = connect_db()
        user = db.execute(
            "SELECT id, name, email, password_hash FROM users WHERE email = ?",
            (email.strip().lower(),),
        ).fetchone()
        db.close()
        if user is None or not check_password_hash(user["password_hash"], password):
            self.send_json(401, {"error": "Email or password is incorrect."})
            return
        sid = secrets.token_urlsafe(32)
        SESSIONS[sid] = {"user_id": user["id"], "csrf_token": secrets.token_urlsafe(32)}
        self.send_json_with_cookie(
            200,
            {"user": {"id": user["id"], "name": user["name"], "email": user["email"]}},
            sid,
        )

    def handle_me(self):
        user_id = self.require_login()
        if user_id is None:
            return
        db = connect_db()
        user = db.execute("SELECT id, name, email FROM users WHERE id = ?", (user_id,)).fetchone()
        db.close()
        if user is None:
            cookie = self.session_id()
            if cookie:
                SESSIONS.pop(cookie.value, None)
            self.send_json(401, {"error": "Not signed in."})
            return
        self.send_json(200, {"user": row_dict(user)})

    def handle_dashboard(self):
        user_id = self.require_login()
        if user_id is None:
            return
        db = connect_db()
        counts = {
            "projects": db.execute("SELECT COUNT(*) FROM projects WHERE user_id = ?", (user_id,)).fetchone()[0],
            "active_projects": db.execute(
                "SELECT COUNT(*) FROM projects WHERE user_id = ? AND status = 'In progress'", (user_id,)
            ).fetchone()[0],
            "ideas": db.execute("SELECT COUNT(*) FROM ideas WHERE user_id = ?", (user_id,)).fetchone()[0],
            "open_tasks": db.execute(
                "SELECT COUNT(*) FROM tasks WHERE user_id = ? AND status != 'Done'", (user_id,)
            ).fetchone()[0],
            "completed_tasks": db.execute(
                "SELECT COUNT(*) FROM tasks WHERE user_id = ? AND status = 'Done'", (user_id,)
            ).fetchone()[0],
            "notes": db.execute("SELECT COUNT(*) FROM notes WHERE user_id = ?", (user_id,)).fetchone()[0],
        }
        projects = db.execute(
            "SELECT p.*, COUNT(t.id) AS task_count, "
            "COALESCE(SUM(t.status = 'Done'), 0) AS done_count "
            "FROM projects p LEFT JOIN tasks t ON t.project_id = p.id AND t.user_id = p.user_id "
            "WHERE p.user_id = ? GROUP BY p.id ORDER BY p.created_at DESC LIMIT 4",
            (user_id,),
        ).fetchall()
        tasks = db.execute(
            "SELECT t.*, p.title AS project_title FROM tasks t "
            "LEFT JOIN projects p ON t.project_id = p.id "
            "WHERE t.user_id = ? AND t.status != 'Done' "
            "ORDER BY CASE t.priority WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 ELSE 2 END, "
            "CASE WHEN t.due_date = '' THEN 1 ELSE 0 END, t.due_date LIMIT 5",
            (user_id,),
        ).fetchall()
        activity = db.execute(
            "SELECT message, created_at FROM activities WHERE user_id = ? ORDER BY id DESC LIMIT 6",
            (user_id,),
        ).fetchall()
        db.close()
        self.send_json(200, {
            "counts": counts,
            "projects": [row_dict(row) for row in projects],
            "tasks": [row_dict(row) for row in tasks],
            "activity": [row_dict(row) for row in activity],
        })

    def handle_list(self, resource):
        user_id = self.require_login()
        if user_id is None:
            return
        db = connect_db()
        if resource == "projects":
            columns = "id, title, description, tech_stack, status, color, created_at"
            join = ""
        elif resource == "ideas":
            columns = "id, title, description, tag, status, created_at"
            join = ""
        elif resource == "notes":
            columns = "notes.id, notes.project_id, notes.title, notes.content, notes.language, notes.kind, notes.created_at, p.title AS project_title"
            join = " LEFT JOIN projects p ON p.id = notes.project_id"
        else:
            columns = "tasks.id, tasks.project_id, tasks.title, tasks.status, tasks.priority, tasks.due_date, tasks.created_at, p.title AS project_title"
            join = " LEFT JOIN projects p ON p.id = tasks.project_id"
        rows = db.execute(
            f"SELECT {columns} FROM {resource}{join} WHERE {resource}.user_id = ? "
            f"ORDER BY {resource}.created_at DESC",
            (user_id,),
        ).fetchall()
        items = [row_dict(row) for row in rows]
        if resource == "projects":
            for item in items:
                counts = db.execute(
                    "SELECT COUNT(*) AS total, COALESCE(SUM(status = 'Done'), 0) AS done "
                    "FROM tasks WHERE project_id = ? AND user_id = ?",
                    (item["id"], user_id),
                ).fetchone()
                item["task_count"] = counts["total"]
                item["done_count"] = counts["done"]
        db.close()
        self.send_json(200, {"items": items})

    def handle_create(self, resource):
        user_id = self.require_login()
        if user_id is None:
            return
        data = self.json_body()
        if data is None:
            self.send_json(400, {"error": "Send a JSON object."})
            return
        db = connect_db()
        values, error = validate_resource(resource, data, db, user_id)
        if error:
            db.close()
            self.send_json(400, {"error": error})
            return
        columns = list(values)
        cursor = db.execute(
            f"INSERT INTO {resource} (user_id, {', '.join(columns)}, created_at) "
            f"VALUES ({', '.join('?' for _ in range(len(columns) + 2))})",
            [user_id, *(values[column] for column in columns), now()],
        )
        db.execute(
            "INSERT INTO activities (user_id, message, created_at) VALUES (?, ?, ?)",
            (user_id, f"Added {RESOURCE_CONFIG[resource]['activity']}: {values['title']}", now()),
        )
        db.commit()
        row = db.execute(
            f"SELECT * FROM {resource} WHERE id = ? AND user_id = ?", (cursor.lastrowid, user_id)
        ).fetchone()
        item = row_dict(row)
        if resource == "projects":
            item["task_count"] = 0
            item["done_count"] = 0
        db.close()
        self.send_json(201, {"item": item})

    def handle_update(self, resource, item_id):
        user_id = self.require_login()
        if user_id is None:
            return
        data = self.json_body()
        if data is None:
            self.send_json(400, {"error": "Send a JSON object."})
            return
        db = connect_db()
        row = db.execute(
            f"SELECT * FROM {resource} WHERE id = ? AND user_id = ?", (item_id, user_id)
        ).fetchone()
        if row is None:
            db.close()
            self.send_json(404, {"error": "That item could not be found."})
            return
        values, error = validate_resource(resource, data, db, user_id, row_dict(row))
        if error:
            db.close()
            self.send_json(400, {"error": error})
            return
        columns = list(RESOURCE_CONFIG[resource]["fields"])
        if resource in {"notes", "tasks"}:
            columns.append("project_id")
        db.execute(
            f"UPDATE {resource} SET {', '.join(f'{column} = ?' for column in columns)} "
            "WHERE id = ? AND user_id = ?",
            [*(values[column] for column in columns), item_id, user_id],
        )
        db.execute(
            "INSERT INTO activities (user_id, message, created_at) VALUES (?, ?, ?)",
            (user_id, f"Updated {RESOURCE_CONFIG[resource]['activity']}: {values['title']}", now()),
        )
        db.commit()
        updated = db.execute(
            f"SELECT * FROM {resource} WHERE id = ? AND user_id = ?", (item_id, user_id)
        ).fetchone()
        item = row_dict(updated)
        if resource == "projects":
            counts = db.execute(
                "SELECT COUNT(*) AS total, COALESCE(SUM(status = 'Done'), 0) AS done "
                "FROM tasks WHERE project_id = ? AND user_id = ?", (item_id, user_id)
            ).fetchone()
            item["task_count"] = counts["total"]
            item["done_count"] = counts["done"]
        db.close()
        self.send_json(200, {"item": item})

    def handle_delete(self, resource, item_id):
        user_id = self.require_login()
        if user_id is None:
            return
        db = connect_db()
        row = db.execute(
            f"SELECT title FROM {resource} WHERE id = ? AND user_id = ?", (item_id, user_id)
        ).fetchone()
        if row is None:
            db.close()
            self.send_json(404, {"error": "That item could not be found."})
            return
        db.execute(
            f"DELETE FROM {resource} WHERE id = ? AND user_id = ?", (item_id, user_id)
        )
        db.execute(
            "INSERT INTO activities (user_id, message, created_at) VALUES (?, ?, ?)",
            (user_id, f"Deleted {RESOURCE_CONFIG[resource]['activity']}: {row['title']}", now()),
        )
        db.commit()
        db.close()
        self.send_json(200, {"ok": True})


def main():
    init_db()
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    server = ThreadingHTTPServer((host, port), DevpathHandler)
    print(f"Devpath is running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
