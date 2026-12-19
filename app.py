"""Secure multi-domain URL shortener (Flask + SQLite).

Roles
  admin : everything - domains, users, settings, links on every domain
  user  : created by the admin, assigned to ONE domain; manages that domain's
          links and changes their own password. Nothing else.
"""
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import sqlite3
import time
from datetime import timedelta
from functools import wraps
from urllib.parse import urlsplit

import requests
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from dotenv import load_dotenv
from flask import (Flask, abort, flash, g, make_response, redirect,
                   render_template, request, session, url_for)
from flask_limiter import Limiter

load_dotenv()

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
SECRET_KEY = os.environ.get("SECRET_KEY", "")
if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY must be set in .env and be at least 32 characters.")

BASE_URL = os.environ.get("BASE_URL", "http://localhost:8000").rstrip("/")
BASE_HOST = (urlsplit(BASE_URL).hostname or "").lower()   # first domain (seed only)
SCHEME = urlsplit(BASE_URL).scheme or "https"
DEFAULT_ROOT_REDIRECT = os.environ.get("DEFAULT_ROOT_REDIRECT", "").strip()
TURNSTILE_SITE_KEY = os.environ.get("TURNSTILE_SITE_KEY", "")
TURNSTILE_SECRET_KEY = os.environ.get("TURNSTILE_SECRET_KEY", "")
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "true").lower() == "true"
TRUST_CLOUDFLARE = os.environ.get("TRUST_CLOUDFLARE", "false").lower() == "true"
DB_PATH = os.environ.get("DB_PATH", "data/shortener.db")

TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
MAX_URL_LEN = 2048
MIN_PASSWORD_LEN = 12
MAX_SITE_NAME = 40
MAX_FAVICON = 100 * 1024
LOGIN_MAX_FAILS = 5
LOGIN_WINDOW = 15 * 60
PER_PAGE = 25

SLUG_RE = re.compile(r"[A-Za-z0-9_-]{3,32}")
USERNAME_RE = re.compile(r"[A-Za-z0-9._-]{3,32}")
TS_KEY_RE = re.compile(r"[A-Za-z0-9_-]{8,100}")   # Turnstile site/secret key format
HOST_HEADER_RE = re.compile(r"[a-z0-9.-]{1,253}")
DOMAIN_RE = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")
RANDOM_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
RESERVED_SLUGS = {"admin", "login", "logout", "static", "api", "robots", "favicon",
                  "health", "null", "undefined"}
BLOCKED_TARGET_HOSTS = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "ow.ly",
                        "buff.ly", "rebrand.ly", "cutt.ly"}
THEMES = ("light", "dark", "auto")
FONTS = {"inter": "Inter", "poppins": "Poppins",
         "ibm-plex-sans": "IBM Plex Sans", "roboto": "Roboto"}
DEFAULT_FONT = "inter"

ph = PasswordHasher()  # Argon2id
DUMMY_HASH = ph.hash("dummy-password-for-constant-time")

app = Flask(__name__)

if os.environ.get("TRUST_PROXY", "false").lower() == "true":
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_NAME="__Host-sid" if COOKIE_SECURE else "sid",
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
    MAX_CONTENT_LENGTH=300 * 1024,   # small bodies only (favicon upload <= 100 KB)
)


# --------------------------------------------------------------------------
# Client IP + rate limiting
# --------------------------------------------------------------------------
def client_ip() -> str:
    if TRUST_CLOUDFLARE:
        ip = request.headers.get("CF-Connecting-IP", "").strip()
        try:
            return str(ipaddress.ip_address(ip))
        except ValueError:
            pass
    return request.remote_addr or "0.0.0.0"


# In-memory storage: run gunicorn with ONE worker (threads are fine).
limiter = Limiter(key_func=client_ip, app=app, default_limits=["600/hour"],
                  storage_uri="memory://")


# --------------------------------------------------------------------------
# Database (every query is parameterised -> no SQL injection)
# --------------------------------------------------------------------------
DOMAINS_DDL = """
CREATE TABLE IF NOT EXISTS domains (
    id              INTEGER PRIMARY KEY,
    host            TEXT    NOT NULL UNIQUE,
    site_name       TEXT    NOT NULL,
    root_redirect   TEXT,
    favicon         BLOB,
    favicon_mime    TEXT,
    favicon_updated INTEGER,
    created_at      INTEGER NOT NULL,
    turnstile_site_key   TEXT,
    turnstile_secret_key TEXT
)"""
USERS_DDL = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('admin', 'user')),
    domain_id     INTEGER REFERENCES domains(id) ON DELETE RESTRICT,
    pw_version    INTEGER NOT NULL DEFAULT 1,
    created_at    INTEGER NOT NULL,
    CHECK ((role = 'admin' AND domain_id IS NULL) OR (role = 'user' AND domain_id IS NOT NULL))
)"""
LINKS_DDL = """
CREATE TABLE IF NOT EXISTS {name} (
    id         INTEGER PRIMARY KEY,
    domain_id  INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    slug       TEXT    NOT NULL,
    target_url TEXT    NOT NULL,
    is_custom  INTEGER NOT NULL DEFAULT 0,
    clicks     INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    UNIQUE (domain_id, slug)
)"""
SCHEMA = DOMAINS_DDL + ";\n" + USERS_DDL + ";\n" + LINKS_DDL.format(name="links") + """;
CREATE TABLE IF NOT EXISTS clicks (
    id      INTEGER PRIMARY KEY,
    link_id INTEGER NOT NULL REFERENCES links(id) ON DELETE CASCADE,
    ts      INTEGER NOT NULL,
    ip_hash TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_clicks_link  ON clicks(link_id);
CREATE INDEX IF NOT EXISTS idx_clicks_ts    ON clicks(ts);
CREATE INDEX IF NOT EXISTS idx_links_domain ON links(domain_id);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY,
    ip TEXT NOT NULL,
    ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_ip ON login_attempts(ip, ts);
"""


def connect_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def check_favicon(data: bytes):
    """Return the MIME type if `data` is a small, genuine .ico or .png, else None."""
    if not data or len(data) > MAX_FAVICON:
        return None
    if data[:4] == b"\x00\x00\x01\x00" and len(data) >= 6 \
            and 1 <= int.from_bytes(data[4:6], "little") <= 64:
        return "image/x-icon"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    return None


def _migrate_single_domain(conn):
    """Old layout (one domain, one admin, links.slug UNIQUE) -> multi-domain.

    A backup copy of the database is written first and the whole change is one
    transaction, so a failure leaves the original data untouched.
    """
    backup = DB_PATH + ".pre-multidomain.bak"
    if not os.path.exists(backup):
        dst = sqlite3.connect(backup)
        conn.backup(dst)
        dst.close()
        try:
            os.chmod(backup, 0o600)
        except OSError:
            pass

    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    now = int(time.time())
    site = None
    if "settings" in tables:
        row = conn.execute("SELECT value FROM settings WHERE key = 'site_name'").fetchone()
        site = row[0] if row else None

    fav, fav_mime = None, None
    try:
        with open(os.path.join(app.static_folder, "favicon.ico"), "rb") as fh:
            data = fh.read(MAX_FAVICON + 1)
        fav_mime = check_favicon(data)
        fav = data if fav_mime else None
    except OSError:
        pass

    host = BASE_HOST or "localhost"
    conn.isolation_level = None            # manual transaction control
    conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute("BEGIN")
    try:
        conn.execute(DOMAINS_DDL)
        conn.execute(USERS_DDL)
        cur = conn.execute(
            "INSERT INTO domains (host, site_name, root_redirect, favicon, favicon_mime, "
            "favicon_updated, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (host, site or host, DEFAULT_ROOT_REDIRECT or None, fav, fav_mime,
             now if fav else None, now))
        did = cur.lastrowid
        if "admin" in tables:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, domain_id, pw_version, created_at) "
                "SELECT username, password_hash, 'admin', NULL, pw_version, ? FROM admin WHERE id = 1",
                (now,))
        conn.execute(LINKS_DDL.format(name="links_new"))
        conn.execute(
            "INSERT INTO links_new (id, domain_id, slug, target_url, is_custom, clicks, created_at) "
            "SELECT id, ?, slug, target_url, is_custom, clicks, created_at FROM links", (did,))
        conn.execute("DROP TABLE links")
        conn.execute("ALTER TABLE links_new RENAME TO links")
        if "settings" in tables:
            conn.execute("DELETE FROM settings WHERE key = 'site_name'")
        if conn.execute("PRAGMA foreign_key_check").fetchall():
            raise RuntimeError("Foreign key check failed during migration")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.isolation_level = ""


def init_db():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    conn = connect_db()
    conn.execute("PRAGMA journal_mode = WAL")
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "links" in tables and "domains" not in tables:
        _migrate_single_domain(conn)
    conn.executescript(SCHEMA)
    cols = {r['name'] for r in conn.execute('PRAGMA table_info(domains)')}
    for col in ('turnstile_site_key', 'turnstile_secret_key'):
        if col not in cols:
            conn.execute(f'ALTER TABLE domains ADD COLUMN {col} TEXT')
    conn.commit()
    conn.close()
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass


init_db()


def get_db():
    if "db" not in g:
        g.db = connect_db()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def create_domain(conn, host, site_name=None, root_redirect=None, allow_local=False):
    host = (host or "").strip().lower()
    if not (DOMAIN_RE.fullmatch(host) or (allow_local and host == "localhost")):
        raise ValueError("Enter a domain like go.example.com (no https://, no path).")
    name = clean_site_name(site_name or "", host)
    cur = conn.execute(
        "INSERT INTO domains (host, site_name, root_redirect, created_at) VALUES (?, ?, ?, ?)",
        (host, name, root_redirect or None, int(time.time())))
    conn.commit()
    return cur.lastrowid


# --------------------------------------------------------------------------
# Security headers
# --------------------------------------------------------------------------
CSP = ("default-src 'none'; "
       "script-src 'self' https://challenges.cloudflare.com; "
       "frame-src https://challenges.cloudflare.com; "
       "connect-src 'self' https://challenges.cloudflare.com; "
       "style-src 'self'; font-src 'self'; img-src 'self' data:; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if COOKIE_SECURE:
        resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    if request.path.startswith("/admin"):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


# --------------------------------------------------------------------------
# Which domain is this request for?  (unknown Host header -> 404)
# --------------------------------------------------------------------------
@app.before_request
def resolve_domain():
    if request.endpoint == "static":
        return
    host = request.host.lower().split(":")[0]
    if not HOST_HEADER_RE.fullmatch(host):
        abort(404)
    row = get_db().execute(
        "SELECT id, host, site_name, root_redirect, favicon_updated, turnstile_site_key "
        "FROM domains WHERE host = ?", (host,)).fetchone()
    if not row:
        abort(404)
    g.domain = row


# --------------------------------------------------------------------------
# CSRF protection (every POST needs the per-session token)
# --------------------------------------------------------------------------
def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token
app.jinja_env.globals["SCHEME"] = SCHEME
app.jinja_env.globals["MIN_PASSWORD_LEN"] = MIN_PASSWORD_LEN
app.jinja_env.globals["MAX_SITE_NAME"] = MAX_SITE_NAME


@app.before_request
def csrf_protect():
    if request.method == "POST":
        expected = session.get("csrf", "")
        sent = request.form.get("csrf_token", "")
        if not expected or not hmac.compare_digest(expected, sent):
            abort(400)


@app.template_filter("dt")
def fmt_dt(ts):
    # Malaysia Time (UTC+8, no daylight saving)
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(ts + 8 * 3600)) + " MYT"


# --------------------------------------------------------------------------
# Global look & feel: theme + font (admin-controlled), per-domain name/favicon
# --------------------------------------------------------------------------
def get_settings() -> dict:
    if "settings" not in g:
        try:
            rows = get_db().execute("SELECT key, value FROM settings").fetchall()
        except sqlite3.Error:
            rows = []
        g.settings = {r["key"]: r["value"] for r in rows}
    return g.settings


def save_setting(key: str, value: str):
    db = get_db()
    db.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
               "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))
    db.commit()


@app.context_processor
def inject_site():
    st = get_settings()
    d = g.get("domain")
    return {
        "theme": st.get("theme") if st.get("theme") in THEMES else "light",
        "THEMES": THEMES,
        "font": st.get("font") if st.get("font") in FONTS else DEFAULT_FONT,
        "FONTS": FONTS,
        "domain": d,
        "site_name": d["site_name"] if d else "",
        "favicon_url": (url_for("favicon", v=d["favicon_updated"])
                        if d and d["favicon_updated"] else None),
        "turnstile_site_key": ((d["turnstile_site_key"] if d else None) or TURNSTILE_SITE_KEY),
        "current_user": g.get("user"),
    }


# --------------------------------------------------------------------------
# Auth helpers
# --------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        uid = session.get("uid")
        user = None
        if uid:
            user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        ok = (user is not None
              and session.get("pwv") == user["pw_version"]
              and (user["role"] == "admin" or user["domain_id"] == g.domain["id"]))
        if not ok:
            session.clear()
            return redirect(url_for("login"))
        g.user = user
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def is_admin() -> bool:
    return g.user["role"] == "admin"


def turnstile_secret() -> str:
    """This domain's own Turnstile secret, else the default from .env."""
    row = get_db().execute("SELECT turnstile_site_key, turnstile_secret_key FROM domains "
                           "WHERE id = ?", (g.domain["id"],)).fetchone()
    if row and row["turnstile_site_key"] and row["turnstile_secret_key"]:
        return row["turnstile_secret_key"]
    return TURNSTILE_SECRET_KEY


def verify_turnstile(token: str, ip: str, secret: str = None) -> bool:
    """Server-side Turnstile validation. Fails closed."""
    if not token or len(token) > 2048:
        return False
    try:
        r = requests.post(TURNSTILE_VERIFY_URL, timeout=5, data={
            "secret": secret if secret is not None else TURNSTILE_SECRET_KEY,
            "response": token, "remoteip": ip})
        return r.json().get("success") is True
    except Exception:
        return False


def too_many_failures(ip: str) -> bool:
    since = int(time.time()) - LOGIN_WINDOW
    n = get_db().execute("SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND ts > ?",
                         (ip, since)).fetchone()[0]
    return n >= LOGIN_MAX_FAILS


def record_failure(ip: str):
    db = get_db()
    now = int(time.time())
    db.execute("INSERT INTO login_attempts (ip, ts) VALUES (?, ?)", (ip, now))
    db.execute("DELETE FROM login_attempts WHERE ts < ?", (now - 86400,))
    db.commit()


# --------------------------------------------------------------------------
# Input validation
# --------------------------------------------------------------------------
def own_hosts() -> set:
    return {r["host"] for r in get_db().execute("SELECT host FROM domains")}


def validate_url(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("Enter a URL.")
    if len(raw) > MAX_URL_LEN:
        raise ValueError(f"URL is too long (max {MAX_URL_LEN} characters).")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError("URL contains spaces or control characters.")
    try:
        parts = urlsplit(raw)
        _ = parts.port  # raises on invalid port
    except ValueError:
        raise ValueError("That doesn't look like a valid URL.")
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs are allowed.")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("URL has no host name.")
    if parts.username or parts.password:
        raise ValueError("URLs with embedded credentials are not allowed.")
    if host in own_hosts():
        raise ValueError("You can't shorten a link that points to this shortener.")
    if host in BLOCKED_TARGET_HOSTS:
        raise ValueError("Links to other URL shorteners are not allowed.")

    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            raise ValueError("Private or local addresses are not allowed.")
    except ValueError as exc:
        if "not allowed" in str(exc):
            raise
        if "." not in host or host.endswith((".local", ".localhost", ".internal",
                                              ".lan", ".home", ".corp")):
            raise ValueError("Internal or single-label host names are not allowed.")
    return raw


def validate_slug(slug: str) -> str:
    slug = (slug or "").strip()
    if not SLUG_RE.fullmatch(slug):
        raise ValueError("Custom path must be 3–32 characters: letters, numbers, "
                         "dash or underscore.")
    if slug.lower() in RESERVED_SLUGS:
        raise ValueError("That path is reserved. Choose another.")
    return slug


def clean_site_name(raw: str, fallback: str) -> str:
    name = " ".join((raw or "").split())
    if len(name) > MAX_SITE_NAME or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError(f"Site name can be at most {MAX_SITE_NAME} characters.")
    return name or fallback


def validate_password(pw: str):
    if len(pw) < MIN_PASSWORD_LEN:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
    if len(pw) > 200:
        raise ValueError("Password is too long.")


def random_slug(length: int = 6) -> str:
    return "".join(secrets.choice(RANDOM_ALPHABET) for _ in range(length))


def ip_hash(ip: str) -> str:
    return hmac.new(SECRET_KEY.encode(), ip.encode(), hashlib.sha256).hexdigest()[:20]


def query_int(name: str):
    raw = request.args.get(name, "")
    return int(raw) if re.fullmatch(r"\d{1,9}", raw) else None


# --------------------------------------------------------------------------
# Public routes
# --------------------------------------------------------------------------
@app.route("/")
def index():
    target = g.domain["root_redirect"]
    if target:
        return redirect(target, code=302)
    abort(404)


@app.route("/favicon.ico")
def favicon():
    row = get_db().execute("SELECT favicon, favicon_mime FROM domains WHERE id = ?",
                           (g.domain["id"],)).fetchone()
    if not row or not row["favicon"]:
        abort(404)
    resp = make_response(bytes(row["favicon"]))
    resp.headers["Content-Type"] = row["favicon_mime"]
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


@app.route("/<slug>")
@limiter.limit("60/minute")
def follow(slug):
    if not SLUG_RE.fullmatch(slug):
        abort(404)
    db = get_db()
    link = db.execute("SELECT id, target_url FROM links WHERE domain_id = ? AND slug = ?",
                      (g.domain["id"], slug)).fetchone()
    if not link:
        abort(404)
    if request.method == "GET":
        try:
            db.execute("UPDATE links SET clicks = clicks + 1 WHERE id = ?", (link["id"],))
            db.execute("INSERT INTO clicks (link_id, ts, ip_hash) VALUES (?, ?, ?)",
                       (link["id"], int(time.time()), ip_hash(client_ip())))
            db.commit()
        except sqlite3.Error:
            pass  # never block the redirect on a stats failure
    resp = redirect(link["target_url"], code=302)
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _plain(msg, code):
    return (msg, code, {"Content-Type": "text/plain; charset=utf-8"})


@app.errorhandler(404)
def not_found(_e):
    return _plain("Not found", 404)


@app.errorhandler(400)
def bad_request(_e):
    return _plain("Bad request", 400)


@app.errorhandler(403)
def forbidden(_e):
    return _plain("Forbidden", 403)


@app.errorhandler(413)
def too_large(_e):
    return _plain("Upload too large", 413)


@app.errorhandler(429)
def rate_limited(_e):
    return _plain("Too many requests. Slow down.", 429)


# --------------------------------------------------------------------------
# Login / logout
# --------------------------------------------------------------------------
@app.route("/admin/login", methods=["GET", "POST"])
@limiter.limit("30/hour", methods=["POST"])
def login():
    if request.method == "POST":
        ip = client_ip()
        if too_many_failures(ip):
            flash("Too many failed attempts. Try again in 15 minutes.", "error")
            return render_template("login.html"), 429

        if not verify_turnstile(request.form.get("cf-turnstile-response", ""), ip,
                                turnstile_secret()):
            flash("Captcha check failed. Please try again.", "error")
            return render_template("login.html"), 400

        username = request.form.get("username", "")[:100].strip()
        password = request.form.get("password", "")[:200]
        user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        # Domain users may only sign in on their own domain.
        allowed = bool(user) and (user["role"] == "admin" or user["domain_id"] == g.domain["id"])

        # Always verify a hash so timing doesn't reveal valid usernames.
        try:
            ph.verify(user["password_hash"] if allowed else DUMMY_HASH, password)
            pw_ok = True
        except (VerificationError, InvalidHashError):
            pw_ok = False

        if allowed and pw_ok:
            db = get_db()
            if ph.check_needs_rehash(user["password_hash"]):
                db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                           (ph.hash(password), user["id"]))
            db.execute("DELETE FROM login_attempts WHERE ip = ?", (ip,))
            db.commit()
            session.clear()                    # fresh session on login
            session.permanent = True
            session["uid"] = user["id"]
            session["pwv"] = user["pw_version"]
            return redirect(url_for("dashboard"))

        record_failure(ip)
        flash("Incorrect username or password.", "error")
        return render_template("login.html"), 401

    return render_template("login.html")


@app.route("/admin/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------------------------------
# Dashboard + links  (admin: all domains; user: own domain only)
# --------------------------------------------------------------------------
def link_scope():
    """Domain id a user is restricted to, or None for the admin."""
    return None if is_admin() else g.user["domain_id"]


def get_link_or_404(link_id):
    s = link_scope()
    row = get_db().execute(
        "SELECT l.*, d.host FROM links l JOIN domains d ON d.id = l.domain_id "
        "WHERE l.id = ? AND (? IS NULL OR l.domain_id = ?)", (link_id, s, s)).fetchone()
    if not row:
        abort(404)
    return row


@app.route("/admin")
@login_required
def dashboard():
    db = get_db()
    page = query_int("page") or 1
    domains = []
    if is_admin():
        domains = db.execute("SELECT id, host FROM domains ORDER BY host").fetchall()
        f = query_int("domain")
        if f not in {d["id"] for d in domains}:
            f = None
    else:
        f = g.user["domain_id"]

    total_links = db.execute("SELECT COUNT(*) FROM links WHERE (? IS NULL OR domain_id = ?)",
                             (f, f)).fetchone()[0]
    total_clicks = db.execute("SELECT COALESCE(SUM(clicks), 0) FROM links "
                              "WHERE (? IS NULL OR domain_id = ?)", (f, f)).fetchone()[0]
    clicks_24h = db.execute(
        "SELECT COUNT(*) FROM clicks c JOIN links l ON l.id = c.link_id "
        "WHERE c.ts > ? AND (? IS NULL OR l.domain_id = ?)",
        (int(time.time()) - 86400, f, f)).fetchone()[0]
    visitors = db.execute(
        "SELECT COUNT(DISTINCT c.ip_hash) FROM clicks c JOIN links l ON l.id = c.link_id "
        "WHERE (? IS NULL OR l.domain_id = ?)", (f, f)).fetchone()[0]
    links = db.execute(
        "SELECT l.*, d.host FROM links l JOIN domains d ON d.id = l.domain_id "
        "WHERE (? IS NULL OR l.domain_id = ?) ORDER BY l.id DESC LIMIT ? OFFSET ?",
        (f, f, PER_PAGE, (max(page, 1) - 1) * PER_PAGE)).fetchall()
    pages = max(1, -(-total_links // PER_PAGE))
    return render_template("dashboard.html", links=links, page=page, pages=pages,
                           total_links=total_links, total_clicks=total_clicks,
                           clicks_24h=clicks_24h, visitors=visitors,
                           domains=domains, filter_id=f if is_admin() else None,
                           my_host=g.domain["host"])


@app.route("/admin/links", methods=["POST"])
@login_required
@limiter.limit("60/hour")
def add_link():
    db = get_db()
    try:
        if is_admin():
            raw = request.form.get("domain_id", "")
            dom = (db.execute("SELECT id, host FROM domains WHERE id = ?", (int(raw),)).fetchone()
                   if re.fullmatch(r"\d{1,9}", raw) else None)
            if not dom:
                raise ValueError("Choose a domain.")
        else:
            dom = db.execute("SELECT id, host FROM domains WHERE id = ?",
                             (g.user["domain_id"],)).fetchone()
        target = validate_url(request.form.get("url", ""))
        mode = request.form.get("mode", "random")
        if mode == "custom":
            slug = validate_slug(request.form.get("slug", ""))
            try:
                db.execute("INSERT INTO links (domain_id, slug, target_url, is_custom, created_at) "
                           "VALUES (?, ?, ?, 1, ?)", (dom["id"], slug, target, int(time.time())))
                db.commit()
            except sqlite3.IntegrityError:
                raise ValueError("That custom path is already taken on this domain.")
        elif mode == "random":
            for _ in range(10):
                slug = random_slug(6)
                try:
                    db.execute("INSERT INTO links (domain_id, slug, target_url, is_custom, created_at) "
                               "VALUES (?, ?, ?, 0, ?)", (dom["id"], slug, target, int(time.time())))
                    db.commit()
                    break
                except sqlite3.IntegrityError:
                    continue
            else:
                raise ValueError("Could not generate a unique path. Try again.")
        else:
            raise ValueError("Invalid option.")
        flash(f"Created {SCHEME}://{dom['host']}/{slug}", "ok")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("dashboard"))


@app.route("/admin/links/<int:link_id>/edit", methods=["GET", "POST"])
@login_required
@limiter.limit("60/hour", methods=["POST"])
def edit_link(link_id):
    link = get_link_or_404(link_id)
    if request.method == "POST":
        db = get_db()
        try:
            target = validate_url(request.form.get("url", ""))
            slug = validate_slug(request.form.get("slug", ""))
            changed = slug != link["slug"]
            try:
                db.execute("UPDATE links SET target_url = ?, slug = ?, is_custom = ? WHERE id = ?",
                           (target, slug, 1 if (changed or link["is_custom"]) else 0, link["id"]))
                db.commit()
            except sqlite3.IntegrityError:
                raise ValueError("That path is already taken on this domain.")
            flash("Link updated.", "ok")
            return redirect(url_for("dashboard"))
        except ValueError as exc:
            flash(str(exc), "error")
            return render_template("link_edit.html", link=link,
                                   url_value=request.form.get("url", "")[:2100],
                                   slug_value=request.form.get("slug", "")[:64]), 400
    return render_template("link_edit.html", link=link, url_value=link["target_url"],
                           slug_value=link["slug"])


@app.route("/admin/links/<int:link_id>/delete", methods=["POST"])
@login_required
def delete_link(link_id):
    link = get_link_or_404(link_id)   # 404 if it belongs to another domain
    db = get_db()
    db.execute("DELETE FROM links WHERE id = ?", (link["id"],))
    db.commit()
    flash("Link deleted.", "ok")
    return redirect(url_for("dashboard"))


# --------------------------------------------------------------------------
# Change own password (admin and users)
# --------------------------------------------------------------------------
@app.route("/admin/password", methods=["GET", "POST"])
@login_required
@limiter.limit("10/hour", methods=["POST"])
def change_password():
    if request.method == "POST":
        current = request.form.get("current", "")[:200]
        new = request.form.get("new", "")[:200]
        confirm = request.form.get("confirm", "")[:200]
        try:
            ph.verify(g.user["password_hash"], current)
        except (VerificationError, InvalidHashError):
            flash("Current password is incorrect.", "error")
            return render_template("password.html"), 400
        try:
            validate_password(new)
            if new != confirm:
                raise ValueError("New passwords don't match.")
            if new == current:
                raise ValueError("New password must be different from the current one.")
        except ValueError as exc:
            flash(str(exc), "error")
            return render_template("password.html"), 400
        db = get_db()
        db.execute("UPDATE users SET password_hash = ?, pw_version = pw_version + 1 WHERE id = ?",
                   (ph.hash(new), g.user["id"]))
        db.commit()
        session.clear()  # invalidates this user's sessions
        flash("Password changed. Sign in again.", "ok")
        return redirect(url_for("login"))
    return render_template("password.html")


# --------------------------------------------------------------------------
# ADMIN ONLY: look & feel
# --------------------------------------------------------------------------
@app.route("/admin/theme", methods=["POST"])
@admin_required
def set_theme():
    theme = request.form.get("theme", "")
    if theme not in THEMES:
        abort(400)
    save_setting("theme", theme)
    return redirect(url_for("dashboard"))


@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
@limiter.limit("30/hour", methods=["POST"])
def site_settings():
    if request.method == "POST":
        font = request.form.get("font", "")
        if font not in FONTS:
            abort(400)
        save_setting("font", font)
        flash("Settings saved.", "ok")
        return redirect(url_for("site_settings"))
    return render_template("settings.html")


# --------------------------------------------------------------------------
# ADMIN ONLY: domains
# --------------------------------------------------------------------------
@app.route("/admin/domains", methods=["GET", "POST"])
@admin_required
@limiter.limit("30/hour", methods=["POST"])
def domains():
    db = get_db()
    if request.method == "POST":
        try:
            create_domain(db, request.form.get("host", ""), request.form.get("site_name", ""))
            flash("Domain added. Remember to point its DNS / Apache / Turnstile at this app.", "ok")
        except sqlite3.IntegrityError:
            flash("That domain already exists.", "error")
        except ValueError as exc:
            flash(str(exc), "error")
        return redirect(url_for("domains"))
    rows = db.execute(
        "SELECT d.id, d.host, d.site_name, d.root_redirect, d.favicon_updated, "
        "(d.turnstile_site_key IS NOT NULL AND d.turnstile_secret_key IS NOT NULL) AS own_keys, "
        "(SELECT COUNT(*) FROM links l WHERE l.domain_id = d.id) AS n_links, "
        "(SELECT COALESCE(SUM(clicks), 0) FROM links l WHERE l.domain_id = d.id) AS n_clicks, "
        "(SELECT COUNT(*) FROM users u WHERE u.domain_id = d.id) AS n_users "
        "FROM domains d ORDER BY d.host").fetchall()
    return render_template("domains.html", rows=rows)


def get_domain_or_404(domain_id):
    row = get_db().execute(
        "SELECT id, host, site_name, root_redirect, favicon_updated, turnstile_site_key, "
        "(turnstile_secret_key IS NOT NULL) AS has_secret FROM domains WHERE id = ?",
        (domain_id,)).fetchone()
    if not row:
        abort(404)
    return row


@app.route("/admin/domains/<int:domain_id>", methods=["GET", "POST"])
@admin_required
@limiter.limit("60/hour", methods=["POST"])
def domain_edit(domain_id):
    d = get_domain_or_404(domain_id)
    db = get_db()
    if request.method == "POST":
        try:
            name = clean_site_name(request.form.get("site_name", ""), d["host"])
            root = (request.form.get("root_redirect", "") or "").strip()
            if root:
                root = validate_url(root)
            fav_data, fav_mime = None, None
            up = request.files.get("favicon")
            if up and up.filename:
                fav_data = up.read(MAX_FAVICON + 1)
                fav_mime = check_favicon(fav_data)
                if not fav_mime:
                    raise ValueError("Favicon must be a real .ico or .png file under 100 KB.")
            # Turnstile keys: blank = keep, "clear" = back to the default keys
            site_in = (request.form.get("turnstile_site_key", "") or "").strip()
            secret_in = (request.form.get("turnstile_secret_key", "") or "").strip()
            ts_update = None
            if request.form.get("clear_turnstile") == "1":
                ts_update = (None, None)
            elif site_in or secret_in:
                old = db.execute("SELECT turnstile_site_key, turnstile_secret_key FROM domains "
                                 "WHERE id = ?", (d["id"],)).fetchone()
                new_site = site_in or old["turnstile_site_key"]
                new_secret = secret_in or old["turnstile_secret_key"]
                if not new_site or not new_secret:
                    raise ValueError("Enter both the Turnstile site key and secret key.")
                if not TS_KEY_RE.fullmatch(new_site) or not TS_KEY_RE.fullmatch(new_secret):
                    raise ValueError("Turnstile keys look invalid (letters, numbers, - and _ only).")
                ts_update = (new_site, new_secret)
            db.execute("UPDATE domains SET site_name = ?, root_redirect = ? WHERE id = ?",
                       (name, root or None, d["id"]))
            if ts_update is not None:
                db.execute("UPDATE domains SET turnstile_site_key = ?, turnstile_secret_key = ? "
                           "WHERE id = ?", (ts_update[0], ts_update[1], d["id"]))
            if fav_data:
                db.execute("UPDATE domains SET favicon = ?, favicon_mime = ?, favicon_updated = ? "
                           "WHERE id = ?", (fav_data, fav_mime, int(time.time()), d["id"]))
            elif request.form.get("remove_favicon") == "1":
                db.execute("UPDATE domains SET favicon = NULL, favicon_mime = NULL, "
                           "favicon_updated = NULL WHERE id = ?", (d["id"],))
            db.commit()
            flash("Domain saved.", "ok")
            return redirect(url_for("domain_edit", domain_id=d["id"]))
        except ValueError as exc:
            flash(str(exc), "error")
            return render_template("domain_edit.html", d=d, **_domain_counts(d["id"])), 400
    return render_template("domain_edit.html", d=d, **_domain_counts(d["id"]))


def _domain_counts(domain_id):
    db = get_db()
    return {
        "n_links": db.execute("SELECT COUNT(*) FROM links WHERE domain_id = ?",
                              (domain_id,)).fetchone()[0],
        "n_users": db.execute("SELECT COUNT(*) FROM users WHERE domain_id = ?",
                              (domain_id,)).fetchone()[0],
    }


@app.route("/admin/domains/<int:domain_id>/favicon.ico")
@admin_required
def domain_favicon(domain_id):
    row = get_db().execute("SELECT favicon, favicon_mime FROM domains WHERE id = ?",
                           (domain_id,)).fetchone()
    if not row or not row["favicon"]:
        abort(404)
    resp = make_response(bytes(row["favicon"]))
    resp.headers["Content-Type"] = row["favicon_mime"]
    return resp


@app.route("/admin/domains/<int:domain_id>/delete", methods=["POST"])
@admin_required
def domain_delete(domain_id):
    d = get_domain_or_404(domain_id)
    db = get_db()
    if d["id"] == g.domain["id"]:
        flash("You are signed in on this domain; open another domain to delete it.", "error")
    elif db.execute("SELECT 1 FROM users WHERE domain_id = ?", (d["id"],)).fetchone():
        flash("Delete or reassign this domain's users first.", "error")
    else:
        db.execute("DELETE FROM domains WHERE id = ?", (d["id"],))  # links cascade
        db.commit()
        flash(f"Domain {d['host']} and its links were deleted.", "ok")
        return redirect(url_for("domains"))
    return redirect(url_for("domain_edit", domain_id=d["id"]))


# --------------------------------------------------------------------------
# ADMIN ONLY: users
# --------------------------------------------------------------------------
@app.route("/admin/users", methods=["GET", "POST"])
@admin_required
@limiter.limit("30/hour", methods=["POST"])
def users():
    db = get_db()
    if request.method == "POST":
        try:
            username = request.form.get("username", "").strip()
            if not USERNAME_RE.fullmatch(username):
                raise ValueError("Username: 3–32 characters, letters, numbers, dot, dash, underscore.")
            password = request.form.get("password", "")
            validate_password(password)
            raw = request.form.get("domain_id", "")
            dom = (db.execute("SELECT id, host FROM domains WHERE id = ?", (int(raw),)).fetchone()
                   if re.fullmatch(r"\d{1,9}", raw) else None)
            if not dom:
                raise ValueError("Choose a domain for this user.")
            try:
                db.execute("INSERT INTO users (username, password_hash, role, domain_id, created_at) "
                           "VALUES (?, ?, 'user', ?, ?)",
                           (username, ph.hash(password), dom["id"], int(time.time())))
                db.commit()
            except sqlite3.IntegrityError:
                raise ValueError("That username is already taken.")
            flash(f"User {username} created for {dom['host']}. They sign in at "
                  f"{SCHEME}://{dom['host']}/admin", "ok")
        except ValueError as exc:
            flash(str(exc), "error")
        return redirect(url_for("users"))
    rows = db.execute(
        "SELECT u.id, u.username, u.role, u.created_at, d.host FROM users u "
        "LEFT JOIN domains d ON d.id = u.domain_id ORDER BY u.role, u.username").fetchall()
    doms = db.execute("SELECT id, host FROM domains ORDER BY host").fetchall()
    return render_template("users.html", rows=rows, doms=doms)


def get_domain_user_or_404(user_id):
    row = get_db().execute("SELECT id, username FROM users WHERE id = ? AND role = 'user'",
                           (user_id,)).fetchone()
    if not row:
        abort(404)
    return row


@app.route("/admin/users/<int:user_id>/password", methods=["POST"])
@admin_required
@limiter.limit("30/hour")
def user_reset_password(user_id):
    u = get_domain_user_or_404(user_id)
    try:
        pw = request.form.get("password", "")
        validate_password(pw)
        db = get_db()
        db.execute("UPDATE users SET password_hash = ?, pw_version = pw_version + 1 WHERE id = ?",
                   (ph.hash(pw), u["id"]))
        db.commit()
        flash(f"Password reset for {u['username']}. Their sessions were signed out.", "ok")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("users"))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def user_delete(user_id):
    u = get_domain_user_or_404(user_id)
    db = get_db()
    db.execute("DELETE FROM users WHERE id = ?", (u["id"],))
    db.commit()
    flash(f"User {u['username']} deleted.", "ok")
    return redirect(url_for("users"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)
