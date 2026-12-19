# Secure Multi-Domain URL Shortener

Flask + SQLite. One backend, many domains, two roles, Cloudflare Turnstile on login.

| Role | Can do |
|---|---|
| **Admin** | Everything: add domains (site name, favicon, root redirect), create/reset/delete users, add/edit/view/delete links on every domain, theme & font, see all stats |
| **User** | Created by the admin and assigned to **one domain**. Can sign in only on that domain, manage only that domain's links, change their own password |

Every domain serves its own login page at `https://<domain>/admin` with its own site name and favicon.
The same short path can exist on different domains (`a.com/promo` and `b.com/promo`).

## Setup (new install)

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env              # edit SECRET_KEY, BASE_URL (first domain), Turnstile keys
python manage.py set-password     # creates the admin + registers the first domain
gunicorn -w 1 --threads 4 -b 127.0.0.1:6000 app:app
```

Use **one** gunicorn worker (rate limits live in memory); threads give concurrency.

## Turnstile keys (per domain)

Each domain can have its **own** Cloudflare Turnstile widget: Domains -> Edit -> *Cloudflare Turnstile keys*.
Domains without keys use the default `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` from `.env`.
The secret key is never shown again after saving (leave the field blank to keep it).

The admin can sign in on **any** domain; each login page uses that domain's keys. If one domain's keys
are wrong, sign in on another domain, or fix it from the server:
`python manage.py set-turnstile HOST` / `python manage.py clear-turnstile HOST`.

## Adding another domain

1. Dashboard -> **Domains** -> *Add a domain* (or `python manage.py add-domain go.other.com`).
2. Cloudflare: add the DNS record (orange cloud on).
3. Apache: add a vhost / `ServerAlias` for it that proxies to the same app. Keep `ProxyPreserveHost On` - the app picks the domain from the Host header, and unknown hosts get 404.
4. Cloudflare Turnstile: create a widget for the new hostname and paste its keys in step 5 (or add the hostname to the default widget).
5. Domains -> *Edit*: set site name, Turnstile keys, favicon (.ico/.png, <=100 KB) and root redirect.
6. Users -> create the domain's user(s).

## Upgrading from the single-domain version

On first start the app migrates the database automatically: it writes
`data/shortener.db.pre-multidomain.bak` first, then (in one transaction) creates the first
domain from `BASE_URL`, turns the old admin into an admin user (same password), assigns all existing
links to the first domain, and imports `static/favicon.ico` as that domain's favicon.
Set `DEFAULT_ROOT_REDIRECT` in `.env` before that first start if the bare domain should redirect somewhere
(or set it afterwards under Domains -> Edit).

## Backend (CLI) commands

```
python manage.py set-password      create / reset the admin account
python manage.py add-domain HOST   register a domain
python manage.py list              domains and users
python manage.py set-turnstile HOST   set a domain's Turnstile keys
python manage.py clear-turnstile HOST back to the default keys
python manage.py set-theme dark    light | dark | auto
python manage.py stats
```

## Security measures

| Threat | Protection |
|---|---|
| SQL injection | Every query parameterised; strict regex on slugs/usernames/domains |
| XSS | Jinja auto-escaping, strict CSP (no inline script/style), `nosniff` |
| CSRF | Per-session token on every POST + `SameSite=Strict` cookie |
| Privilege escalation | Role checked server-side on every admin route; users' queries are always scoped to their own domain (IDs from other domains return 404) |
| Cross-domain access | Users can only sign in on their assigned domain; cookies are host-only (`__Host-`) |
| Host-header abuse | Requests for hosts not registered in the app get 404 |
| Brute force | Turnstile (server-verified, fails closed) + 5 fails/15 min per-IP lockout + Argon2id + rate limits |
| User enumeration | Constant-time hash check even for unknown users / wrong domain; generic error |
| Sessions | HttpOnly, Secure, 2 h lifetime, rotated at login, revoked on password change/reset |
| Malicious destinations | http(s) only; no credentials, private/local IPs, links to any of your own domains, or other shorteners |
| Malicious uploads | Favicons must be genuine .ico/.png (magic bytes), <=100 KB, stored in DB, served with correct type + `nosniff`; SVG rejected |
| Privacy | Visitor IPs stored only as a keyed HMAC hash |

## Production checklist

* `COOKIE_SECURE=true` (HTTPS). Real Turnstile keys.
* Behind Cloudflare: `TRUST_CLOUDFLARE=true` **and** firewall the origin to Cloudflare IPs.
  Behind only Apache: `TRUST_PROXY=true`.
* Keep `.env` and `data/` readable only by the service user. Back up `data/shortener.db`.
