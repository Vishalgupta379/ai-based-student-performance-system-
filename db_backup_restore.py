"""
Automated SQLite Backup, Integrity Verification, and Safe Atomic Recovery Utility
for EduPredict (student_performance.db).

Usage:
  python3 db_backup_restore.py backup
  python3 db_backup_restore.py verify [--db path/to/db.db]
  python3 db_backup_restore.py restore --backup path/to/backup.db [--yes]
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile

from config import BaseConfig

REQUIRED_CORE_TABLES = (
    "students",
    "users",
    "subjects",
    "exams",
    "subject_marks",
    "attendance_records",
    "assignments",
    "predictions",
    "chatbot_conversations",
)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_database(db_path):
    """
    Validate SQLite structural integrity, FK constraints, and core table row counts.
    Returns an audit summary dict and raises RuntimeError on integrity violations.
    """
    if not os.path.exists(db_path):
        raise FileNotFoundError(f"Database file not found: {db_path}")

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if str(integrity).lower() != "ok":
            raise RuntimeError(f"SQLite PRAGMA integrity_check failed: {integrity}")

        fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
        if fk_errors:
            raise RuntimeError(f"SQLite foreign key violations detected: {len(fk_errors)}")

        existing_tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        missing = [t for t in REQUIRED_CORE_TABLES if t not in existing_tables]
        if missing:
            raise RuntimeError(f"Missing required core tables: {missing}")

        counts = {}
        for t in sorted(existing_tables):
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", t):
                raise RuntimeError(f"Unexpected SQLite table identifier: {t!r}")
            quoted_table = '"' + t.replace('"', '""') + '"'
            counts[t] = conn.execute("SELECT COUNT(*) FROM " + quoted_table).fetchone()[0]
        return {
            "path": db_path,
            "size_bytes": os.path.getsize(db_path),
            "sha256": _sha256(db_path),
            "integrity_check": integrity,
            "foreign_key_violations": 0,
            "table_count": len(existing_tables),
            "row_counts": counts,
        }
    finally:
        conn.close()


def create_backup(db_path=None, backup_dir=None, keep_latest=20):
    """
    Create a hot online SQLite backup using sqlite3.Connection.backup(),
    verify its integrity, and write a companion JSON verification manifest.
    """
    src_path = os.path.abspath(db_path or BaseConfig.DB_PATH)
    out_dir = os.path.abspath(backup_dir or BaseConfig.BACKUP_DIR)
    os.makedirs(out_dir, exist_ok=True)

    # Verify source before backing up
    verify_database(src_path)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_path = os.path.join(out_dir, f"student_performance_{stamp}.db")
    manifest_path = f"{backup_path}.json"

    with sqlite3.connect(f"file:{src_path}?mode=ro", uri=True) as src_conn:
        with sqlite3.connect(backup_path) as dst_conn:
            src_conn.backup(dst_conn)

    report = verify_database(backup_path)
    report["created_at_utc"] = datetime.now(timezone.utc).isoformat()
    report["source_path"] = src_path

    with open(manifest_path, "w", encoding="utf-8") as mf:
        json.dump(report, mf, indent=2)

    if keep_latest and keep_latest > 0:
        backups = sorted(
            f for f in os.listdir(out_dir) if f.startswith("student_performance_") and f.endswith(".db")
        )
        for old_name in backups[:-keep_latest]:
            old_db = os.path.join(out_dir, old_name)
            old_mf = f"{old_db}.json"
            if os.path.exists(old_db):
                os.remove(old_db)
            if os.path.exists(old_mf):
                os.remove(old_mf)

    return backup_path, manifest_path, report


def restore_backup(backup_path, target_db_path=None):
    """
    Safely restore a verified backup over target_db_path:
      1. Verify backup integrity before modifying anything.
      2. Take a safety snapshot of the existing live target DB.
      3. Stage restoration to a temporary DB via sqlite3.backup(), verify it,
         then atomically replace target_db_path.
    """
    src_backup = os.path.abspath(backup_path)
    target_path = os.path.abspath(target_db_path or BaseConfig.DB_PATH)
    backup_report = verify_database(src_backup)

    safety_snapshot = None
    if os.path.exists(target_path):
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safety_dir = os.path.dirname(src_backup)
        safety_snapshot = os.path.join(safety_dir, f"pre_restore_snapshot_{stamp}.db")
        with sqlite3.connect(f"file:{target_path}?mode=ro", uri=True) as live_conn:
            with sqlite3.connect(safety_snapshot) as snap_conn:
                live_conn.backup(snap_conn)
        verify_database(safety_snapshot)

    target_dir = os.path.dirname(target_path) or "."
    os.makedirs(target_dir, exist_ok=True)
    fd, staged_path = tempfile.mkstemp(prefix=".restore_stage_", suffix=".db", dir=target_dir)
    os.close(fd)
    try:
        with sqlite3.connect(f"file:{src_backup}?mode=ro", uri=True) as b_conn:
            with sqlite3.connect(staged_path) as s_conn:
                b_conn.backup(s_conn)
        staged_report = verify_database(staged_path)
        shutil.copymode(src_backup, staged_path)
        os.replace(staged_path, target_path)
        final_report = verify_database(target_path)
        return {
            "restored_from": src_backup,
            "target_path": target_path,
            "safety_snapshot": safety_snapshot,
            "source_sha256": backup_report["sha256"],
            "restored_sha256": staged_report["sha256"],
            "final_report": final_report,
        }
    finally:
        if os.path.exists(staged_path):
            os.remove(staged_path)


def main():
    parser = argparse.ArgumentParser(description="EduPredict SQLite Backup & Recovery CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_bak = sub.add_parser("backup", help="Create and verify an online SQLite backup")
    p_bak.add_argument("--db", default=None, help="Source DB path (default: BaseConfig.DB_PATH)")
    p_bak.add_argument("--out", default=None, help="Backup directory (default: data/backups)")
    p_bak.add_argument("--keep", type=int, default=20, help="Number of rotating backups to retain")

    p_ver = sub.add_parser("verify", help="Verify SQLite integrity and FK constraints")
    p_ver.add_argument("--db", default=BaseConfig.DB_PATH, help="DB path to verify")

    p_res = sub.add_parser("restore", help="Safely restore a verified backup after snapshotting live DB")
    p_res.add_argument("--backup", required=True, help="Verified backup .db file to restore")
    p_res.add_argument("--target", default=BaseConfig.DB_PATH, help="Target DB path")
    p_res.add_argument("--yes", action="store_true", help="Confirm restoration")

    args = parser.parse_args()
    if args.command == "backup":
        bak, mf, rep = create_backup(args.db, args.out, keep_latest=args.keep)
        print(f"Backup created & verified: {bak}")
        print(f"Manifest: {mf} (students={rep['row_counts'].get('students')}, predictions={rep['row_counts'].get('predictions')})")
    elif args.command == "verify":
        rep = verify_database(args.db)
        print(json.dumps(rep, indent=2))
    elif args.command == "restore":
        if not args.yes:
            print("Aborting restore: pass --yes to confirm replacing target database.", file=sys.stderr)
            sys.exit(2)
        res = restore_backup(args.backup, args.target)
        print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
