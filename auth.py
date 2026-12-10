"""Local accounts, password hashing, sessions, and the activity log."""
import getpass
import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from http.cookies import CookieError, SimpleCookie

COOKIE_NAME = "qananse_session"
SESSION_SECONDS = 8 * 60 * 60
ROLES = ("Administrator", "Analyst")

def audit(db, actor, event, target=""):
    at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute("INSERT INTO activity(at, actor, event, target) VALUES (?, ?, ?, ?)",
               (at, actor, event, target))

def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)

def new_credentials(username, password):
    if not 3 <= len(username) <= 64 or not all(c.isalnum() or c in "_.-" for c in username):
        raise ValueError("Use 3–64 letters, numbers, dots, underscores, or hyphens for the username.")
    if not 12 <= len(password) <= 128:
        raise ValueError("Use a password with 12–128 characters.")
    salt = secrets.token_bytes(16)
    return (username, salt, password_hash(password, salt))

class Auth:
    def __init__(self, database):
        self.database = database
        self.lock = threading.Lock()
        self.sessions = {}
        self.failures = 0
        self.retry_at = 0
        self.dummy_salt = secrets.token_bytes(16)
        with self.db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, salt BLOB NOT NULL, password_hash BLOB NOT NULL, role TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)")
            db.execute("CREATE TABLE IF NOT EXISTS activity (id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL, target TEXT NOT NULL)")
            initialized = db.execute("SELECT 1 FROM users LIMIT 1").fetchone()
        self.setup_code = None if initialized else secrets.token_urlsafe(12)

    def db(self):
        connection = sqlite3.connect(self.database)
        connection.row_factory = sqlite3.Row
        return connection

    def reset_password(self):
        with self.db() as db:
            row = db.execute("SELECT username FROM users WHERE role = 'Administrator' AND enabled = 1 ORDER BY rowid LIMIT 1").fetchone()
            if not row:
                raise ValueError("Start the app first to create your local administrator.")
            username = row["username"]
            password = getpass.getpass(f"New password for {username}: ")
            if password != getpass.getpass("Confirm new password: "):
                raise ValueError("Passwords did not match.")
            _, salt, digest = new_credentials(username, password)
            db.execute("UPDATE users SET salt = ?, password_hash = ? WHERE username = ?", (salt, digest, username))
            audit(db, "Local console", "Reset administrator password", username)

    def login(self, username, password, setup_code=None):
        with self.lock, self.db() as db:
            if time.monotonic() < self.retry_at:
                raise PermissionError("Too many unsuccessful attempts. Wait one minute and try again.")
            existing = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if setup_code is not None:
                if self.setup_code is None:
                    raise ValueError("The first account already exists. Sign in.")
                valid = hmac.compare_digest(setup_code.encode(), self.setup_code.encode())
            else:
                salt = existing["salt"] if existing else self.dummy_salt
                digest = password_hash(password, salt)
                valid = bool(existing and hmac.compare_digest(digest, existing["password_hash"]) and existing["enabled"])
            if not valid:
                self.failures += 1
                if self.failures >= 5:
                    self.retry_at = time.monotonic() + 60
                    self.failures = 0
                audit(db, existing["username"] if existing else "(unidentified)", "Unsuccessful sign-in")
                db.commit()
                raise PermissionError("The username, password, or setup code was incorrect.")
            if setup_code is not None:
                credentials = new_credentials(username, password)
                db.execute("BEGIN IMMEDIATE")
                if db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                    self.setup_code = None
                    raise ValueError("The first account already exists. Sign in.")
                db.execute("INSERT INTO users(username, salt, password_hash, role) VALUES (?, ?, ?, 'Administrator')", credentials)
                audit(db, username, "Created workspace administrator", username)
                role = "Administrator"
            else:
                role = existing["role"]
            audit(db, username, "Signed in")
            db.commit()
            if setup_code is not None:
                self.setup_code = None
            self.failures = 0
            session = secrets.token_urlsafe(32)
            now = time.monotonic()
            profile = dict(username=username, role=role, csrf=secrets.token_urlsafe(32))
            self.sessions = {key: entry for key, entry in self.sessions.items() if entry[1] > now}
            self.sessions[session] = (profile, now + SESSION_SECONDS)
            return session, profile

    def session_key(self, header):
        cookie = SimpleCookie()
        try:
            cookie.load(header)
        except CookieError:
            return ""
        value = cookie.get(COOKIE_NAME)
        return value.value if value else ""

    def session(self, header):
        key = self.session_key(header)
        with self.lock:
            entry = self.sessions.get(key)
            if entry and entry[1] > time.monotonic():
                return entry[0]
            self.sessions.pop(key, None)
            return None

    def logout(self, header):
        with self.lock, self.db() as db:
            entry = self.sessions.pop(self.session_key(header), None)
            if entry:
                audit(db, entry[0]["username"], "Signed out")

    def add_user(self, actor, username, password, role):
        if role not in ROLES:
            raise ValueError("Choose a supported user role.")
        credentials = new_credentials(username, password)
        with self.lock, self.db() as db:
            try:
                db.execute("INSERT INTO users(username, salt, password_hash, role) VALUES (?, ?, ?, ?)",
                           (*credentials, role))
            except sqlite3.IntegrityError as exc:
                raise ValueError("This username is already in use.") from exc
            audit(db, actor, f"Added {role.lower()}", username)

    def set_enabled(self, actor, username, enabled):
        if username == actor and not enabled:
            raise ValueError("You cannot disable your own account.")
        with self.lock, self.db() as db:
            cursor = db.execute("UPDATE users SET enabled = ? WHERE username = ? AND enabled != ?",
                                (int(enabled), username, int(enabled)))
            if not cursor.rowcount:
                raise ValueError("The account is missing or is already in that state.")
            if not enabled:
                self.revoke(username)
            audit(db, actor, "Enabled account" if enabled else "Disabled account", username)

    def revoke(self, username):
        self.sessions = {key: entry for key, entry in self.sessions.items() if entry[0]["username"] != username}

    def change_password(self, username, current, new_password):
        with self.lock, self.db() as db:
            row = db.execute("SELECT salt, password_hash FROM users WHERE username = ? AND enabled = 1", (username,)).fetchone()
            if not row or not hmac.compare_digest(password_hash(current, row["salt"]), row["password_hash"]):
                raise ValueError("The current password was incorrect.")
            _, salt, digest = new_credentials(username, new_password)
            db.execute("UPDATE users SET salt = ?, password_hash = ? WHERE username = ?", (salt, digest, username))
            audit(db, username, "Changed password")
            self.revoke(username)
