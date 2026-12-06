# EduPredict — Production Deployment Guide

## 1. Environment Configuration

Copy [.env.example](.env.example) and configure environment variables in your process manager or `.env`:

| Variable | Production Default / Requirement | Purpose |
| :--- | :--- | :--- |
| `EDUPREDICT_ENV` | `production` | Enables `ProductionConfig` (`DEBUG=False`, `TEMPLATES_AUTO_RELOAD=False`) |
| `SECRET_KEY` | **Required (>= 24 chars)** | Signs Flask session cookies & CSRF tokens; startup aborts if missing/weak |
| `FLASK_HTTPS` | `true` (behind TLS proxy) | Sets `SESSION_COOKIE_SECURE=True`; set `false` only for HTTP localhost testing |
| `FLASK_DEBUG` | `false` | Disables interactive debugger in production |
| `EDUPREDICT_HOST` | `127.0.0.1` | WSGI bind interface behind reverse proxy |
| `EDUPREDICT_PORT` | `5001` | Application listen port (also respects `PORT`) |
| `EDUPREDICT_DB_PATH` | `student_performance.db` | Absolute or relative path to SQLite database |
| `EDUPREDICT_BACKUP_DIR` | `data/backups` | Target directory for automated verified SQLite backups |

Generate a strong secret key:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

---

## 2. Launching with Production WSGI Server

Use `wsgi:application` instead of Flask's development server:

### Option A: Gunicorn (Linux / macOS — recommended behind Nginx/Caddy TLS)

```bash
EDUPREDICT_ENV=production \
SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')" \
FLASK_HTTPS=true \
gunicorn --workers 2 --threads 4 --bind 127.0.0.1:5001 wsgi:application
```

*(Note: Keep SQLite concurrent workers modest, e.g. `--workers 1 --threads 4` or `--workers 2 --threads 4`, matching SQLite write serialization and `busy_timeout = 5000` ms.)*

### Option B: Waitress (Cross-platform)

```bash
EDUPREDICT_ENV=production \
SECRET_KEY="<strong-secret>" \
FLASK_HTTPS=true \
waitress-serve --host=127.0.0.1 --port=5001 wsgi:application
```

### Option C: Bundled WSGI Runner (`wsgi.py`)

Uses Waitress if installed, or Python's stdlib `wsgiref.simple_server` otherwise:

```bash
EDUPREDICT_ENV=production \
SECRET_KEY="<strong-secret>" \
FLASK_HTTPS=false \
.venv/bin/python3 wsgi.py
```

---

## 3. Reverse Proxy & Health Checks

* Terminate HTTPS at Nginx/Caddy/load balancer and forward to `127.0.0.1:5001` with `X-Forwarded-For` and `X-Forwarded-Proto`.
* Monitor `GET /health` -> expects HTTP `200` and JSON `{"status": "ok", "database": "ok", "ml_model": "loaded", ...}` (returns `503` if DB or ML pipeline fails).

---

## 4. Runtime Database Note

* **Runtime Backend:** SQLite (`student_performance.db` via `sqlite3`).
* **PostgreSQL Blueprint:** `schema_postgres.sql` is maintained in structural parity with SQLite DDL and indexes for future PostgreSQL adoption, but PostgreSQL drivers (`psycopg`/`psycopg2`) are not currently configured in runtime code.
