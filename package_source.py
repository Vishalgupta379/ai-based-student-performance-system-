"""
Clean Source Archive Packager for EduPredict.

Builds a minimal, secret-free ZIP archive suitable for submission or code review:
  - Excludes .env / .env.local secrets (retains .env.example)
  - Excludes runtime SQLite databases (*.db), backups, and temporary caches
  - Excludes .venv, .git, __pycache__, .pytest_cache, node_modules, and OS artifacts
  - Optionally bundles a freshly initialized, sanitized SQLite database (zero chat history)

Usage:
  python3 package_source.py
  python3 package_source.py --with-sanitized-db
  python3 package_source.py --schema-only-db --output dist/EduPredict-clean.zip
"""

import argparse
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

EXCLUDED_DIR_NAMES = {
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    "htmlcov",
    "node_modules",
    "dist",
    "build",
    "backups",
}

EXCLUDED_EXACT_PATHS = {
    ".env",
    ".env.local",
    ".DS_Store",
    "package-lock.json",
    "student_performance.db",
    "data/app_backup_ml_integration.py",
}

EXCLUDED_SUFFIXES = (
    ".pyc",
    ".pyo",
    ".pyd",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".zip",
    ".log",
)


def _should_exclude(rel_path, is_dir=False):
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm == ".":
        return False
    parts = norm.split("/")
    if any(part in EXCLUDED_DIR_NAMES for part in parts):
        return True
    if norm in EXCLUDED_EXACT_PATHS:
        return True
    base = parts[-1]
    if base.startswith(".env.") and base != ".env.example":
        return True
    if base == ".DS_Store":
        return True
    if is_dir:
        return False
    if norm.startswith("data/") and "_backup_" in base:
        return True
    if norm.endswith(EXCLUDED_SUFFIXES):
        return True
    return False


def _create_sanitized_db(dest_db_path, schema_only=False):
    """Create a fresh SQLite DB in an isolated temp path with zero chat/personal history."""
    probe = (
        "import os, sys; "
        f"sys.path.insert(0, {BASE_DIR!r}); "
        "import database; "
        "database.init_db()"
    )
    env = dict(os.environ)
    env["EDUPREDICT_ENV"] = "testing"
    env["EDUPREDICT_DB_PATH"] = os.path.abspath(dest_db_path)
    subprocess.run([sys.executable, "-c", probe], cwd=BASE_DIR, env=env, check=True)

    conn = sqlite3.connect(dest_db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        if schema_only:
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            ]
            # Clear tables with FK enforcement suspended, then re-verify
            conn.execute("PRAGMA foreign_keys = OFF")
            for tbl in tables:
                quoted = '"' + tbl.replace('"', '""') + '"'
                conn.execute(f"DELETE FROM {quoted}")
            conn.execute("DELETE FROM sqlite_sequence")
            conn.execute("PRAGMA foreign_keys = ON")
        else:
            # Always keep chatbot conversation logs empty in shareable demo snapshots
            conn.execute("DELETE FROM chatbot_conversations")
        conn.commit()
        conn.execute("VACUUM")
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if str(integrity).lower() != "ok":
            raise RuntimeError(f"Sanitized DB failed integrity check: {integrity}")
    finally:
        conn.close()


def create_clean_archive(output_path=None, include_sanitized_db=False, schema_only_db=False):
    out_path = os.path.abspath(output_path or os.path.join(BASE_DIR, "dist", "EduPredict-clean-source.zip"))
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    file_count = 0
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(BASE_DIR):
            rel_root = os.path.relpath(root, BASE_DIR)
            if rel_root == ".":
                rel_root = ""

            dirs[:] = sorted(
                d for d in dirs
                if not _should_exclude(os.path.join(rel_root, d) if rel_root else d, is_dir=True)
            )
            for fname in sorted(files):
                rel_file = (os.path.join(rel_root, fname) if rel_root else fname).replace("\\", "/")
                if _should_exclude(rel_file, is_dir=False):
                    continue
                zf.write(os.path.join(root, fname), arcname=rel_file)
                file_count += 1

        if include_sanitized_db or schema_only_db:
            tmp_dir = tempfile.mkdtemp(prefix="edupredict_sanitized_db_")
            try:
                tmp_db = os.path.join(tmp_dir, "student_performance.db")
                _create_sanitized_db(tmp_db, schema_only=schema_only_db)
                zf.write(tmp_db, arcname="student_performance.db")
                file_count += 1
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

    return out_path, file_count


def main():
    parser = argparse.ArgumentParser(description="Create a clean, secret-free source archive of EduPredict.")
    parser.add_argument(
        "--output",
        default=os.path.join(BASE_DIR, "dist", "EduPredict-clean-source.zip"),
        help="Destination ZIP file path (default: dist/EduPredict-clean-source.zip)",
    )
    parser.add_argument(
        "--with-sanitized-db",
        action="store_true",
        help="Include a freshly seeded SQLite DB with empty chatbot history.",
    )
    parser.add_argument(
        "--schema-only-db",
        action="store_true",
        help="Include an empty 16-table SQLite DB (schema only, 0 rows).",
    )
    args = parser.parse_args()

    archive_path, count = create_clean_archive(
        output_path=args.output,
        include_sanitized_db=args.with_sanitized_db,
        schema_only_db=args.schema_only_db,
    )
    size_kb = round(os.path.getsize(archive_path) / 1024.0, 1)
    print(f"Created clean archive: {archive_path} ({count} files, {size_kb} KB)")


if __name__ == "__main__":
    main()
