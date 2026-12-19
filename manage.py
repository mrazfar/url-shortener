#!/usr/bin/env python3
"""Backend admin tool.

  python manage.py set-password        create the admin account, or reset its password
  python manage.py add-domain HOST     register a domain (e.g. go.example.com)
  python manage.py list                show domains and users
  python manage.py set-turnstile HOST  set a domain's Turnstile keys (recovery)
  python manage.py clear-turnstile HOST  put a domain back on the default keys
  python manage.py set-theme X         X = light | dark | auto
  python manage.py stats               print link/click totals
"""
import getpass
import sqlite3
import sys

from app import (BASE_HOST, DEFAULT_ROOT_REDIRECT, MIN_PASSWORD_LEN, USERNAME_RE,
                 connect_db, create_domain, init_db, ph)
import time


def set_password():
    init_db()
    conn = connect_db()
    row = conn.execute("SELECT id, username FROM users WHERE role = 'admin' "
                       "ORDER BY id LIMIT 1").fetchone()
    default = row["username"] if row else "admin"
    username = input(f"Admin username [{default}]: ").strip() or default
    if not USERNAME_RE.fullmatch(username):
        sys.exit("Username: 3-32 characters, letters, numbers, dot, dash, underscore.")
    pw = getpass.getpass("New password: ")
    if len(pw) < MIN_PASSWORD_LEN:
        sys.exit(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
    if pw != getpass.getpass("Repeat password: "):
        sys.exit("Passwords do not match.")
    h = ph.hash(pw)
    try:
        if row:
            # bumping pw_version logs out every existing session
            conn.execute("UPDATE users SET username = ?, password_hash = ?, "
                         "pw_version = pw_version + 1 WHERE id = ?", (username, h, row["id"]))
        else:
            conn.execute("INSERT INTO users (username, password_hash, role, domain_id, created_at) "
                         "VALUES (?, ?, 'admin', NULL, ?)", (username, h, int(time.time())))
        conn.commit()
    except sqlite3.IntegrityError:
        sys.exit("That username is already used by another account.")
    if not conn.execute("SELECT 1 FROM domains").fetchone():
        create_domain(conn, BASE_HOST or "localhost", root_redirect=DEFAULT_ROOT_REDIRECT,
                      allow_local=True)
        print(f"Created first domain: {BASE_HOST or 'localhost'}")
    print("Admin credentials saved. Existing admin sessions are now invalid.")


def add_domain(host):
    init_db()
    conn = connect_db()
    try:
        create_domain(conn, host, allow_local=True)
    except sqlite3.IntegrityError:
        sys.exit("That domain already exists.")
    except ValueError as exc:
        sys.exit(str(exc))
    print(f"Domain {host.lower()} added.")


def list_all():
    conn = connect_db()
    print("Domains:")
    for d in conn.execute("SELECT id, host, site_name FROM domains ORDER BY host"):
        print(f"  [{d['id']}] {d['host']}  ({d['site_name']})")
    print("Users:")
    for u in conn.execute("SELECT u.username, u.role, d.host FROM users u "
                          "LEFT JOIN domains d ON d.id = u.domain_id ORDER BY u.role, u.username"):
        print(f"  {u['username']}  {u['role']}  {u['host'] or 'all domains'}")


def set_turnstile(host):
    from app import TS_KEY_RE
    init_db()
    conn = connect_db()
    if not conn.execute("SELECT 1 FROM domains WHERE host = ?", (host.lower(),)).fetchone():
        sys.exit("Unknown domain. Run: python manage.py list")
    site = input("Turnstile site key: ").strip()
    secret = getpass.getpass("Turnstile secret key: ").strip()
    if not (TS_KEY_RE.fullmatch(site) and TS_KEY_RE.fullmatch(secret)):
        sys.exit("Keys look invalid (letters, numbers, - and _ only).")
    conn.execute("UPDATE domains SET turnstile_site_key = ?, turnstile_secret_key = ? WHERE host = ?",
                 (site, secret, host.lower()))
    conn.commit()
    print(f"Turnstile keys saved for {host.lower()}.")


def clear_turnstile(host):
    init_db()
    conn = connect_db()
    cur = conn.execute("UPDATE domains SET turnstile_site_key = NULL, turnstile_secret_key = NULL "
                       "WHERE host = ?", (host.lower(),))
    conn.commit()
    print("Done - now using the default keys." if cur.rowcount else "Unknown domain.")


def stats():
    conn = connect_db()
    n = conn.execute("SELECT COUNT(*) FROM links").fetchone()[0]
    c = conn.execute("SELECT COALESCE(SUM(clicks),0) FROM links").fetchone()[0]
    print(f"Links: {n}  Clicks: {c}")


def set_theme(theme):
    if theme not in ("light", "dark", "auto"):
        sys.exit("Theme must be: light, dark or auto.")
    init_db()
    conn = connect_db()
    conn.execute("INSERT INTO settings (key, value) VALUES ('theme', ?) "
                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (theme,))
    conn.commit()
    print(f"Theme set to {theme}.")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["set-password"]:
        set_password()
    elif len(a) == 2 and a[0] == "add-domain":
        add_domain(a[1])
    elif len(a) == 2 and a[0] == "set-theme":
        set_theme(a[1])
    elif len(a) == 2 and a[0] == "set-turnstile":
        set_turnstile(a[1])
    elif len(a) == 2 and a[0] == "clear-turnstile":
        clear_turnstile(a[1])
    elif a == ["list"]:
        list_all()
    elif a == ["stats"]:
        stats()
    else:
        sys.exit(__doc__)
