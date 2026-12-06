# EduPredict — Database Backup & Safe Recovery Procedures

All backup, verification, and restore workflows use SQLite's online `sqlite3.Connection.backup()` API via [db_backup_restore.py](db_backup_restore.py) and **never delete or reset existing records**.

---

## 1. Automated Hot Backup

Creates a consistent snapshot inside `data/backups/`, runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check`, records row counts + SHA-256 checksum into a `.json` manifest, and retains the most recent 20 backups:

```bash
.venv/bin/python3 db_backup_restore.py backup
```

Optional scheduling via cron (e.g., daily at 02:00 UTC):

```cron
0 2 * * * cd /path/to/EduPredict && .venv/bin/python3 db_backup_restore.py backup >> data/backups/backup.log 2>&1
```

---

## 2. Database Integrity Verification

Inspects SQLite structural integrity (`PRAGMA integrity_check = ok`), foreign key consistency (`PRAGMA foreign_key_check = 0 violations`), required core tables, SHA-256 digest, and per-table row counts:

```bash
.venv/bin/python3 db_backup_restore.py verify
# Verify a specific backup file:
.venv/bin/python3 db_backup_restore.py verify --db data/backups/student_performance_YYYYMMDD_HHMMSS.db
```

---

## 3. Safe Atomic Recovery Procedure

1. Stop active write workers if possible (recommended under maintenance window).
2. Execute atomic restore:

```bash
.venv/bin/python3 db_backup_restore.py restore \
  --backup data/backups/student_performance_YYYYMMDD_HHMMSS.db \
  --yes
```

What `restore` performs atomically:
1. Validates the source backup file first (`integrity_check`, `foreign_key_check`, core tables).
2. Captures an automatic safety snapshot of the current live DB (`pre_restore_snapshot_<timestamp>.db`).
3. Restores into a temporary staged file in the destination directory, re-verifies integrity, and atomically replaces the target database via `os.replace()`.
4. Run `.venv/bin/python3 db_backup_restore.py verify` and check `GET /health` after restart.
