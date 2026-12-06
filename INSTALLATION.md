# EduPredict — Installation Guide

## Prerequisites

* **Python:** 3.9+ (verified on Python `3.9.6`)
* **OS:** macOS / Linux / Windows
* **Runtime Database:** SQLite (bundled with Python `sqlite3`, no external DB daemon required)

---

## 1. Create and Activate Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate        # macOS / Linux
# .venv\Scripts\activate         # Windows
```

## 2. Install Dependencies

For local development/verification (matches the locked runtime environment):

```bash
pip install -r requirements.txt
```

For production WSGI hosting (`gunicorn` on Unix or `waitress` cross-platform):

```bash
pip install -r requirements-prod.txt
```

## 3. Initialize & Verify Database Safely

Running `database.py` applies idempotent tables, indexes, model-version columns, and summary reconciliation **without** deleting or overwriting existing records:

```bash
.venv/bin/python3 database.py
.venv/bin/python3 db_backup_restore.py verify
```

## 4. Verify Pretrained ML Pipeline

Confirm [models/student_performance_model.pkl](models/student_performance_model.pkl) and [models/model_metadata.json](models/model_metadata.json) load cleanly:

```bash
.venv/bin/python3 models/predict.py
```

## 5. Run Local Development Server

```bash
EDUPREDICT_ENV=development FLASK_DEBUG=true .venv/bin/python3 app.py
```

Open `http://127.0.0.1:5001` and check readiness at `http://127.0.0.1:5001/health`.
