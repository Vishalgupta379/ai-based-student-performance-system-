import os
import secrets
import sqlite3
import string
from werkzeug.security import generate_password_hash

from config import BASE_DIR, resolve_db_path

DB_PATH = resolve_db_path()


def get_db_path():
    """Return the active canonical SQLite database path."""
    return os.path.abspath(DB_PATH)


def hash_password(password):
    """Hash a password using PBKDF2-SHA256 for cross-platform Python compatibility."""
    return generate_password_hash(password, method="pbkdf2:sha256")


def get_db_connection():
    """Create and return a SQLite database connection with busy timeout, Row factory, and FK enforcement."""
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _migrate_users_table_if_needed(cursor):
    """Safely migrate legacy users table so 'parent' role is permitted."""
    row = cursor.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='users'"
    ).fetchone()
    if row is None or "'parent'" in row[0]:
        return

    cursor.execute("PRAGMA foreign_keys = OFF")
    cursor.execute(
        """
        CREATE TABLE users_migrated (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'teacher', 'student', 'parent')),
            student_record_id INTEGER,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (student_record_id) REFERENCES students (id) ON DELETE SET NULL
        )
        """
    )
    cursor.execute(
        """
        INSERT INTO users_migrated (id, username, password_hash, role, student_record_id, created_at)
        SELECT id, username, password_hash, role, student_record_id, created_at
        FROM users
        """
    )
    cursor.execute("DROP TABLE users")
    cursor.execute("ALTER TABLE users_migrated RENAME TO users")
    cursor.execute("PRAGMA foreign_keys = ON")


def init_db():
    """Initialize and safely migrate the database schema and seed sample data if empty."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id TEXT UNIQUE NOT NULL,
            student_name TEXT NOT NULL,
            class_name TEXT NOT NULL,
            attendance_percentage REAL NOT NULL,
            previous_exam_marks REAL NOT NULL,
            assignment_marks REAL NOT NULL,
            study_hours_per_week REAL NOT NULL,
            actual_final_marks REAL DEFAULT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    # Safe column migration for existing students table
    existing_student_cols = {
        col[1] for col in cursor.execute("PRAGMA table_info(students)").fetchall()
    }
    student_migrations = [
        ("actual_final_marks", "ALTER TABLE students ADD COLUMN actual_final_marks REAL DEFAULT NULL"),
        ("email", "ALTER TABLE students ADD COLUMN email TEXT DEFAULT NULL"),
        ("course", "ALTER TABLE students ADD COLUMN course TEXT DEFAULT ''"),
        ("year_level", "ALTER TABLE students ADD COLUMN year_level TEXT DEFAULT ''"),
        ("section", "ALTER TABLE students ADD COLUMN section TEXT DEFAULT 'A'"),
        ("roll_number", "ALTER TABLE students ADD COLUMN roll_number TEXT DEFAULT ''"),
        ("phone", "ALTER TABLE students ADD COLUMN phone TEXT DEFAULT ''"),
        ("is_active", "ALTER TABLE students ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1"),
    ]
    for col_name, ddl in student_migrations:
        if col_name not in existing_student_cols:
            cursor.execute(ddl)

    cursor.execute("SELECT COUNT(*) FROM students")
    if cursor.fetchone()[0] == 0:
        sample_students = [
            ("STU101", "Aarav Sharma", "B.Sc CS - Year 2", 92.5, 86.0, 90.0, 18.0, None),
            ("STU102", "Priya Patel", "B.Sc CS - Year 2", 88.0, 79.5, 84.0, 15.5, None),
            ("STU103", "Rohan Verma", "B.Sc CS - Year 1", 74.0, 64.0, 70.0, 10.0, None),
            ("STU104", "Sneha Iyer", "B.Sc CS - Year 3", 95.0, 91.5, 94.0, 22.0, None),
            ("STU105", "Kabir Khan", "B.Sc CS - Year 1", 68.5, 58.0, 62.5, 8.0, None),
            ("STU106", "Ananya Gupta", "B.Sc CS - Year 3", 84.0, 76.0, 81.0, 14.0, None),
        ]
        cursor.executemany(
            """
            INSERT INTO students (
                student_id,
                student_name,
                class_name,
                attendance_percentage,
                previous_exam_marks,
                assignment_marks,
                study_hours_per_week,
                actual_final_marks
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            sample_students,
        )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS predictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_record_id INTEGER NOT NULL,
            student_id TEXT NOT NULL,
            student_name TEXT NOT NULL,
            previous_exam_marks REAL NOT NULL,
            attendance_percentage REAL NOT NULL,
            assignment_marks REAL NOT NULL,
            study_hours_per_week REAL NOT NULL,
            predicted_final_marks REAL NOT NULL,
            performance_status TEXT NOT NULL,
            model_name TEXT NOT NULL,
            model_version TEXT NOT NULL DEFAULT '',
            predicted_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (student_record_id) REFERENCES students (id) ON DELETE CASCADE
        )
        """
    )

    # Backward-compatible migration: tag existing predictions with model_version
    # without deleting or altering any historical scores or timestamps.
    existing_pred_cols = {
        col[1] for col in cursor.execute("PRAGMA table_info(predictions)").fetchall()
    }
    if "model_version" not in existing_pred_cols:
        cursor.execute(
            "ALTER TABLE predictions ADD COLUMN model_version TEXT NOT NULL DEFAULT ''"
        )

    from models.predict import get_active_model_version, load_metadata

    active_version = get_active_model_version()
    trained_raw = str(load_metadata().get("trained_at_utc") or "2026-11-26T13:26:14")
    trained_cutoff_sqlite = trained_raw[:19].replace("T", " ")

    cursor.execute(
        """
        UPDATE predictions
        SET model_version = 'legacy-2026-11-25'
        WHERE COALESCE(model_version, '') = ''
          AND predicted_at < ?
        """,
        (trained_cutoff_sqlite,),
    )
    cursor.execute(
        """
        UPDATE predictions
        SET model_version = ?
        WHERE COALESCE(model_version, '') = ''
          AND predicted_at >= ?
        """,
        (active_version, trained_cutoff_sqlite),
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'teacher', 'student', 'parent')),
            student_record_id INTEGER,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (student_record_id) REFERENCES students (id) ON DELETE SET NULL
        )
        """
    )
    _migrate_users_table_if_needed(cursor)

    # Safe column migration for existing users table
    existing_user_cols = {
        col[1] for col in cursor.execute("PRAGMA table_info(users)").fetchall()
    }
    user_migrations = [
        ("email", "ALTER TABLE users ADD COLUMN email TEXT DEFAULT NULL"),
        ("full_name", "ALTER TABLE users ADD COLUMN full_name TEXT DEFAULT ''"),
        ("is_active", "ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1"),
        ("must_change_password", "ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0"),
    ]
    for col_name, ddl in user_migrations:
        if col_name not in existing_user_cols:
            cursor.execute(ddl)

    cursor.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique
        ON users(LOWER(email))
        WHERE email IS NOT NULL AND email != ''
        """
    )
    cursor.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_students_email_unique
        ON students(LOWER(email))
        WHERE email IS NOT NULL AND email != ''
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS teachers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE NOT NULL,
            employee_id TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE,
            department TEXT DEFAULT 'Computer Science',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS parents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE,
            phone TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS courses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            course_code TEXT UNIQUE NOT NULL,
            course_name TEXT NOT NULL,
            class_name TEXT UNIQUE NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS assignment_submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            assignment_id INTEGER NOT NULL,
            student_record_id INTEGER NOT NULL,
            submission_notes TEXT DEFAULT '',
            submitted_at TEXT DEFAULT CURRENT_TIMESTAMP,
            marks_obtained REAL DEFAULT NULL,
            status TEXT NOT NULL DEFAULT 'Submitted' CHECK(status IN ('Submitted', 'Graded')),
            UNIQUE(assignment_id, student_record_id),
            FOREIGN KEY (assignment_id) REFERENCES assignments (id) ON DELETE CASCADE,
            FOREIGN KEY (student_record_id) REFERENCES students (id) ON DELETE CASCADE
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS chatbot_conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            student_record_id INTEGER DEFAULT NULL,
            context_label TEXT DEFAULT '',
            question TEXT NOT NULL,
            reply TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
            FOREIGN KEY (student_record_id) REFERENCES students (id) ON DELETE SET NULL
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS parent_students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            parent_user_id INTEGER NOT NULL,
            student_record_id INTEGER NOT NULL,
            relationship TEXT DEFAULT 'Parent',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(parent_user_id, student_record_id),
            FOREIGN KEY (parent_user_id) REFERENCES users (id) ON DELETE CASCADE,
            FOREIGN KEY (student_record_id) REFERENCES students (id) ON DELETE CASCADE
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS teacher_students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            teacher_user_id INTEGER NOT NULL,
            student_record_id INTEGER NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(teacher_user_id, student_record_id),
            FOREIGN KEY (teacher_user_id) REFERENCES users (id) ON DELETE CASCADE,
            FOREIGN KEY (student_record_id) REFERENCES students (id) ON DELETE CASCADE
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS teacher_subjects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            teacher_user_id INTEGER NOT NULL,
            subject_id INTEGER NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(teacher_user_id, subject_id),
            FOREIGN KEY (teacher_user_id) REFERENCES users (id) ON DELETE CASCADE,
            FOREIGN KEY (subject_id) REFERENCES subjects (id) ON DELETE CASCADE
        )    
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS assignments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_record_id INTEGER NOT NULL,
            subject_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            due_date TEXT NOT NULL,
            marks_obtained REAL DEFAULT NULL,
            max_marks REAL NOT NULL DEFAULT 100.0,
            status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending', 'Submitted', 'Graded')),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (student_record_id) REFERENCES students (id) ON DELETE CASCADE,
            FOREIGN KEY (subject_id) REFERENCES subjects (id) ON DELETE CASCADE
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS subjects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject_code TEXT UNIQUE NOT NULL,
            subject_name TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS exams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            exam_name TEXT UNIQUE NOT NULL,
            exam_order INTEGER NOT NULL,
            exam_date TEXT NOT NULL
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS subject_marks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_record_id INTEGER NOT NULL,
            subject_id INTEGER NOT NULL,
            exam_id INTEGER NOT NULL,
            marks_obtained REAL NOT NULL,
            max_marks REAL NOT NULL DEFAULT 100.0,
            recorded_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(student_record_id, subject_id, exam_id),
            FOREIGN KEY (student_record_id) REFERENCES students (id) ON DELETE CASCADE,
            FOREIGN KEY (subject_id) REFERENCES subjects (id) ON DELETE CASCADE,
            FOREIGN KEY (exam_id) REFERENCES exams (id) ON DELETE CASCADE
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS attendance_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_record_id INTEGER NOT NULL,
            month_label TEXT NOT NULL,
            month_order INTEGER NOT NULL,
            classes_attended INTEGER NOT NULL,
            total_classes INTEGER NOT NULL,
            attendance_percentage REAL NOT NULL,
            UNIQUE(student_record_id, month_label),
            FOREIGN KEY (student_record_id) REFERENCES students (id) ON DELETE CASCADE
        )
        """
    )

    # Seed users if empty
    if cursor.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        default_users = [
            ("admin", hash_password("admin123"), "admin", None),
            ("teacher", hash_password("teacher123"), "teacher", None),
        ]
        for s_row in cursor.execute("SELECT id, student_id FROM students ORDER BY id ASC").fetchall():
            default_users.append(
                (s_row[1].lower(), hash_password("student123"), "student", s_row[0])
            )
        cursor.executemany(
            "INSERT INTO users (username, password_hash, role, student_record_id) VALUES (?, ?, ?, ?)",
            default_users,
        )

    # Seed demo parent accounts cleanly so all 6 sample students have a dedicated parent login
    parent_seeds = [
        ("parent1", "STU101"),
        ("parent2", "STU105"),
        ("parent3", "STU102"),
        ("parent4", "STU103"),
        ("parent5", "STU104"),
        ("parent6", "STU106"),
    ]
    for p_username, target_stu_id in parent_seeds:
        stu_row = cursor.execute(
            "SELECT id FROM students WHERE student_id = ?", (target_stu_id,)
        ).fetchone()
        if stu_row is None:
            continue
        has_parent = cursor.execute(
            "SELECT 1 FROM parent_students WHERE student_record_id = ?",
            (stu_row[0],),
        ).fetchone()
        if (
            has_parent is None
            and cursor.execute("SELECT 1 FROM users WHERE username = ?", (p_username,)).fetchone() is None
        ):
            cursor.execute(
                "INSERT INTO users (username, password_hash, role, student_record_id) VALUES (?, ?, 'parent', NULL)",
                (p_username, hash_password("parent123")),
            )
            p_user_id = cursor.lastrowid
            cursor.execute(
                "INSERT OR IGNORE INTO parent_students (parent_user_id, student_record_id, relationship) VALUES (?, ?, 'Parent')",
                (p_user_id, stu_row[0]),
            )

    # Seed teacher-student authorizations if empty (assign Year 1 & Year 2 students to default teacher)
    if cursor.execute("SELECT COUNT(*) FROM teacher_students").fetchone()[0] == 0:
        teacher_row = cursor.execute(
            "SELECT id FROM users WHERE role = 'teacher' ORDER BY id ASC LIMIT 1"
        ).fetchone()
        if teacher_row is not None:
            assigned_students = cursor.execute(
                "SELECT id FROM students WHERE student_id IN ('STU101', 'STU102', 'STU103', 'STU105')"
            ).fetchall()
            cursor.executemany(
                "INSERT OR IGNORE INTO teacher_students (teacher_user_id, student_record_id) VALUES (?, ?)",
                [(teacher_row[0], s[0]) for s in assigned_students],
            )

    # Seed subjects if empty
    if cursor.execute("SELECT COUNT(*) FROM subjects").fetchone()[0] == 0:
        cursor.executemany(
            "INSERT INTO subjects (subject_code, subject_name) VALUES (?, ?)",
            [
                ("CS101", "Data Structures"),
                ("CS102", "Database Systems"),
                ("CS103", "Python Programming"),
                ("MA101", "Discrete Mathematics"),
                ("AI101", "Machine Learning Basics"),
            ],
        )

    # Seed exams if empty
    if cursor.execute("SELECT COUNT(*) FROM exams").fetchone()[0] == 0:
        cursor.executemany(
            "INSERT INTO exams (exam_name, exam_order, exam_date) VALUES (?, ?, ?)",
            [
                ("Midterm 1", 1, "2026-08-15"),
                ("Midterm 2", 2, "2026-09-25"),
                ("Pre-Final", 3, "2026-11-05"),
            ],
        )

    # Seed subject_marks for sample students if empty
    if cursor.execute("SELECT COUNT(*) FROM subject_marks").fetchone()[0] == 0:
        subj_map = {
            row[0]: row[1]
            for row in cursor.execute("SELECT subject_code, id FROM subjects").fetchall()
        }
        exam_map = {
            row[0]: row[1]
            for row in cursor.execute("SELECT exam_name, id FROM exams").fetchall()
        }
        stu_map = {
            row[0]: row[1]
            for row in cursor.execute("SELECT student_id, id FROM students").fetchall()
        }

        # Realistic per-student subject & exam marks (including improving & declining trends)
        seed_profiles = {
            "STU101": {
                "Midterm 1": {"CS101": 82, "CS102": 84, "CS103": 88, "MA101": 76, "AI101": 85},
                "Midterm 2": {"CS101": 84, "CS102": 85, "CS103": 90, "MA101": 78, "AI101": 88},
                "Pre-Final": {"CS101": 86, "CS102": 87, "CS103": 93, "MA101": 75, "AI101": 89},
            },
            "STU102": {
                "Midterm 1": {"CS101": 76, "CS102": 78, "CS103": 80, "MA101": 71, "AI101": 77},
                "Midterm 2": {"CS101": 78, "CS102": 80, "CS103": 82, "MA101": 72, "AI101": 80},
                "Pre-Final": {"CS101": 80, "CS102": 82, "CS103": 85, "MA101": 69, "AI101": 81.5},
            },
            "STU103": {
                # Declining trend across exams
                "Midterm 1": {"CS101": 72, "CS102": 70, "CS103": 75, "MA101": 65, "AI101": 73},
                "Midterm 2": {"CS101": 68, "CS102": 66, "CS103": 71, "MA101": 59, "AI101": 68},
                "Pre-Final": {"CS101": 65, "CS102": 63, "CS103": 68, "MA101": 56, "AI101": 66},
            },
            "STU104": {
                "Midterm 1": {"CS101": 88, "CS102": 90, "CS103": 91, "MA101": 85, "AI101": 90},
                "Midterm 2": {"CS101": 90, "CS102": 91, "CS103": 93, "MA101": 87, "AI101": 92},
                "Pre-Final": {"CS101": 92, "CS102": 93, "CS103": 95, "MA101": 86, "AI101": 94},
            },
            "STU105": {
                # Struggling student with sharp weakness in Discrete Math & Data Structures
                "Midterm 1": {"CS101": 56, "CS102": 62, "CS103": 66, "MA101": 49, "AI101": 61},
                "Midterm 2": {"CS101": 54, "CS102": 61, "CS103": 64, "MA101": 47, "AI101": 59},
                "Pre-Final": {"CS101": 52, "CS102": 60, "CS103": 65, "MA101": 45, "AI101": 58},
            },
            "STU106": {
                "Midterm 1": {"CS101": 74, "CS102": 75, "CS103": 78, "MA101": 68, "AI101": 75},
                "Midterm 2": {"CS101": 75, "CS102": 77, "CS103": 79, "MA101": 69, "AI101": 77},
                "Pre-Final": {"CS101": 77, "CS102": 78, "CS103": 81, "MA101": 67, "AI101": 79},
            },
        }

        marks_rows = []
        for s_code, exams_dict in seed_profiles.items():
            s_rec_id = stu_map.get(s_code)
            if not s_rec_id:
                continue
            for e_name, subj_scores in exams_dict.items():
                e_id = exam_map.get(e_name)
                if not e_id:
                    continue
                for sub_code, score in subj_scores.items():
                    sub_id = subj_map.get(sub_code)
                    if sub_id:
                        marks_rows.append((s_rec_id, sub_id, e_id, float(score), 100.0))

        if marks_rows:
            cursor.executemany(
                """
                INSERT OR IGNORE INTO subject_marks (
                    student_record_id, subject_id, exam_id, marks_obtained, max_marks
                ) VALUES (?, ?, ?, ?, ?)
                """,
                marks_rows,
            )

    # Seed monthly attendance trends if empty
    if cursor.execute("SELECT COUNT(*) FROM attendance_records").fetchone()[0] == 0:
        att_seed_profiles = {
            "STU101": [("Aug", 1, 19, 20), ("Sep", 2, 18, 20), ("Oct", 3, 19, 20), ("Nov", 4, 18, 20)],
            "STU102": [("Aug", 1, 18, 20), ("Sep", 2, 17, 20), ("Oct", 3, 18, 20), ("Nov", 4, 17, 20)],
            "STU103": [("Aug", 1, 17, 20), ("Sep", 2, 15, 20), ("Oct", 3, 14, 20), ("Nov", 4, 13, 20)],
            "STU104": [("Aug", 1, 19, 20), ("Sep", 2, 19, 20), ("Oct", 3, 19, 20), ("Nov", 4, 19, 20)],
            "STU105": [("Aug", 1, 15, 20), ("Sep", 2, 14, 20), ("Oct", 3, 13, 20), ("Nov", 4, 13, 20)],
            "STU106": [("Aug", 1, 17, 20), ("Sep", 2, 17, 20), ("Oct", 3, 17, 20), ("Nov", 4, 16, 20)],
        }
        stu_map = {
            row[0]: row[1]
            for row in cursor.execute("SELECT student_id, id FROM students").fetchall()
        }
        att_rows = []
        for s_code, months in att_seed_profiles.items():
            s_rec_id = stu_map.get(s_code)
            if not s_rec_id:
                continue
            for m_label, m_order, attended, total in months:
                pct = round((attended / total) * 100.0, 1)
                att_rows.append((s_rec_id, m_label, m_order, attended, total, pct))
        if att_rows:
            cursor.executemany(
                """
                INSERT OR IGNORE INTO attendance_records (
                    student_record_id, month_label, month_order, classes_attended, total_classes, attendance_percentage
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                att_rows,
            )

    # Ensure every existing student has a linked student login account (without duplicating)
    existing_linked_student_ids = {
        row[0]
        for row in cursor.execute(
            "SELECT student_record_id FROM users WHERE role = 'student' AND student_record_id IS NOT NULL"
        ).fetchall()
    }
    for s_id, s_code in cursor.execute("SELECT id, student_id FROM students").fetchall():
        if s_id not in existing_linked_student_ids:
            uname = s_code.lower()
            if cursor.execute("SELECT 1 FROM users WHERE LOWER(username) = ?", (uname,)).fetchone() is None:
                cursor.execute(
                    "INSERT INTO users (username, password_hash, role, student_record_id) VALUES (?, ?, 'student', ?)",
                    (uname, hash_password("student123"), s_id),
                )

    # Seed teacher-subject assignments if empty (assign CS101, CS102, CS103, MA101 to default teacher)
    if cursor.execute("SELECT COUNT(*) FROM teacher_subjects").fetchone()[0] == 0:
        teacher_row = cursor.execute(
            "SELECT id FROM users WHERE role = 'teacher' ORDER BY id ASC LIMIT 1"
        ).fetchone()
        if teacher_row is not None:
            assigned_subjs = cursor.execute(
                "SELECT id FROM subjects WHERE subject_code IN ('CS101', 'CS102', 'CS103', 'MA101')"
            ).fetchall()
            cursor.executemany(
                "INSERT OR IGNORE INTO teacher_subjects (teacher_user_id, subject_id) VALUES (?, ?)",
                [(teacher_row[0], sub[0]) for sub in assigned_subjs],
            )

    # Seed sample graded & pending assignments if empty
    if cursor.execute("SELECT COUNT(*) FROM assignments").fetchone()[0] == 0:
        subj_map = {
            row[0]: row[1]
            for row in cursor.execute("SELECT subject_code, id FROM subjects").fetchall()
        }
        students_all = cursor.execute(
            "SELECT id, assignment_marks FROM students ORDER BY id ASC"
        ).fetchall()
        assign_rows = []
        for s_rec_id, avg_a in students_all:
            base = float(avg_a)
            if "CS103" in subj_map:
                assign_rows.append((s_rec_id, subj_map["CS103"], "Python Lab Project", "2026-11-10", min(100.0, round(base + 3.0, 1)), 100.0, "Graded"))
            if "CS101" in subj_map:
                assign_rows.append((s_rec_id, subj_map["CS101"], "Trees & Graphs Problem Set", "2026-11-18", max(0.0, round(base - 3.0, 1)), 100.0, "Graded"))
            if "MA101" in subj_map:
                assign_rows.append((s_rec_id, subj_map["MA101"], "Discrete Proofs Worksheet", "2026-12-05", None, 100.0, "Pending"))
        if assign_rows:
            cursor.executemany(
                """
                INSERT INTO assignments (
                    student_record_id, subject_id, title, due_date, marks_obtained, max_marks, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                assign_rows,
            )

    cursor.execute("CREATE INDEX IF NOT EXISTS idx_chatbot_user ON chatbot_conversations(user_id, id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_assign_sub_student ON assignment_submissions(student_record_id, assignment_id)")

    # Backfill profile columns on existing student rows without altering academic metrics
    for s_row in cursor.execute(
        "SELECT id, student_id, student_name, class_name, email, course, year_level, roll_number FROM students"
    ).fetchall():
        cls_txt = s_row[3] or ""
        parts = [p.strip() for p in cls_txt.split(" - ", 1)]
        course_val = s_row[5] or (parts[0] if parts else cls_txt)
        year_val = s_row[6] or (parts[1] if len(parts) > 1 else "")
        roll_val = s_row[7] or s_row[1]
        email_val = s_row[4] or f"{s_row[1].lower()}@student.edupredict.edu"
        cursor.execute(
            """
            UPDATE students
            SET email = ?, course = ?, year_level = ?, roll_number = ?
            WHERE id = ?
            """,
            (email_val, course_val, year_val, roll_val, s_row[0]),
        )

    # Seed courses table from existing classes if empty
    if cursor.execute("SELECT COUNT(*) FROM courses").fetchone()[0] == 0:
        distinct_classes = cursor.execute("SELECT DISTINCT class_name FROM students ORDER BY class_name ASC").fetchall()
        for idx, (cname,) in enumerate(distinct_classes, start=1):
            parts = [p.strip() for p in (cname or "").split(" - ", 1)]
            course_nm = parts[0] if parts else cname
            code = f"CRS{100 + idx}"
            cursor.execute(
                "INSERT OR IGNORE INTO courses (course_code, course_name, class_name) VALUES (?, ?, ?)",
                (code, course_nm, cname),
            )

    # Ensure at least 2 teachers exist for multi-teacher isolation
    if cursor.execute("SELECT COUNT(*) FROM users WHERE role = 'teacher'").fetchone()[0] < 2:
        if cursor.execute("SELECT 1 FROM users WHERE username = 'teacher2'").fetchone() is None:
            cursor.execute(
                """
                INSERT INTO users (username, password_hash, role, email, full_name, is_active)
                VALUES (?, ?, 'teacher', ?, ?, 1)
                """,
                ("teacher2", hash_password("teacher123"), "teacher2@edupredict.edu", "Prof. Meera Nair"),
            )
            t2_id = cursor.lastrowid
            t2_students = cursor.execute(
                "SELECT id FROM students WHERE student_id IN ('STU104', 'STU106')"
            ).fetchall()
            cursor.executemany(
                "INSERT OR IGNORE INTO teacher_students (teacher_user_id, student_record_id) VALUES (?, ?)",
                [(t2_id, st[0]) for st in t2_students],
            )
            t2_subjs = cursor.execute(
                "SELECT id FROM subjects WHERE subject_code IN ('AI101', 'CS101')"
            ).fetchall()
            cursor.executemany(
                "INSERT OR IGNORE INTO teacher_subjects (teacher_user_id, subject_id) VALUES (?, ?)",
                [(t2_id, sb[0]) for sb in t2_subjs],
            )

    # Backfill users email / full_name & teachers/parents tables
    for u_row in cursor.execute(
        "SELECT id, username, role, student_record_id, email, full_name FROM users ORDER BY id ASC"
    ).fetchall():
        uid, uname, role, srec_id, u_email, u_name = u_row
        if not u_email:
            u_email = f"{uname.lower()}@edupredict.edu"
        if not u_name:
            if role == "student" and srec_id is not None:
                st = cursor.execute("SELECT student_name FROM students WHERE id = ?", (srec_id,)).fetchone()
                u_name = st[0] if st else uname.capitalize()
            elif role == "admin":
                u_name = "System Administrator"
            elif role == "teacher":
                u_name = "Prof. Rajesh Kulkarni" if uname == "teacher" else uname.capitalize()
            else:
                u_name = f"Guardian ({uname})"
        cursor.execute("UPDATE users SET email = ?, full_name = ? WHERE id = ?", (u_email, u_name, uid))

        if role == "teacher":
            cursor.execute(
                """
                INSERT OR IGNORE INTO teachers (user_id, employee_id, full_name, email, department)
                VALUES (?, ?, ?, ?, 'Computer Science')
                """,
                (uid, f"TCH{100 + uid}", u_name, u_email),
            )
        elif role == "parent":
            cursor.execute(
                """
                INSERT OR IGNORE INTO parents (user_id, full_name, email)
                VALUES (?, ?, ?)
                """,
                (uid, u_name, u_email),
            )

    # Phase 3 integrity & lookup indexes (idempotent, preserves existing rows)
    index_ddls = [
        "CREATE INDEX IF NOT EXISTS idx_subject_marks_student ON subject_marks(student_record_id, exam_id)",
        "CREATE INDEX IF NOT EXISTS idx_attendance_records_student ON attendance_records(student_record_id, month_order)",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_attendance_student_month_ci ON attendance_records(student_record_id, LOWER(TRIM(month_label)))",
        "CREATE INDEX IF NOT EXISTS idx_assignments_student_subject ON assignments(student_record_id, subject_id)",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_assignments_unique_ci ON assignments(student_record_id, subject_id, LOWER(TRIM(title)))",
        "CREATE INDEX IF NOT EXISTS idx_assignment_submissions_assignment ON assignment_submissions(assignment_id, student_record_id)",
        "CREATE INDEX IF NOT EXISTS idx_predictions_student_version ON predictions(student_record_id, model_version, id)",
    ]
    for ddl in index_ddls:
        cursor.execute(ddl)

    # Phase 3.1 idempotent summary reconciliation from authoritative detail tables
    reconcile_student_academic_summaries(conn=conn)

    conn.commit()
    conn.close()


# -------------------- Student CRUD --------------------

def get_all_students(include_inactive=True, search_q=""):
    """Fetch student records ordered by most recently added, with optional active and search filters."""
    conn = get_db_connection()
    query = "SELECT * FROM students WHERE 1=1"
    params = []
    if not include_inactive:
        query += " AND is_active = 1"
    if search_q:
        like = f"%{search_q.strip()}%"
        query += " AND (student_name LIKE ? OR student_id LIKE ? OR COALESCE(email, '') LIKE ? OR class_name LIKE ?)"
        params.extend([like, like, like, like])
    query += " ORDER BY id DESC"
    students = conn.execute(query, params).fetchall()
    conn.close()
    return students


def get_student_by_id(record_id):
    """Fetch a single student record by its primary key ID."""
    conn = get_db_connection()
    student = conn.execute("SELECT * FROM students WHERE id = ?", (record_id,)).fetchone()
    conn.close()
    return student


def get_student_by_student_id(student_id):
    """Fetch a single student record by its unique string student_id (e.g., STU101)."""
    conn = get_db_connection()
    student = conn.execute(
        "SELECT * FROM students WHERE UPPER(student_id) = UPPER(?)",
        (student_id.strip(),),
    ).fetchone()
    conn.close()
    return student


def get_student_by_email(email):
    """Fetch a student record by email address."""
    if not email:
        return None
    conn = get_db_connection()
    row = conn.execute(
        "SELECT * FROM students WHERE LOWER(email) = LOWER(?)",
        (email.strip(),),
    ).fetchone()
    conn.close()
    return row


def add_student(
    student_id,
    student_name,
    class_name,
    attendance_percentage,
    previous_exam_marks,
    assignment_marks,
    study_hours_per_week,
    actual_final_marks=None,
    email=None,
    course="",
    year_level="",
    section="A",
    roll_number="",
    phone="",
):
    """Insert a new student record into the database."""
    clean_email = email.strip().lower() if email and email.strip() else None
    clean_roll = roll_number.strip() or student_id
    parts = [p.strip() for p in (class_name or "").split(" - ", 1)]
    clean_course = course.strip() or (parts[0] if parts else class_name)
    clean_year = year_level.strip() or (parts[1] if len(parts) > 1 else "")

    conn = get_db_connection()
    try:
        cursor = conn.execute(
            """
            INSERT INTO students (
                student_id,
                student_name,
                class_name,
                attendance_percentage,
                previous_exam_marks,
                assignment_marks,
                study_hours_per_week,
                actual_final_marks,
                email,
                course,
                year_level,
                section,
                roll_number,
                phone,
                is_active
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                student_id,
                student_name,
                class_name,
                attendance_percentage,
                previous_exam_marks,
                assignment_marks,
                study_hours_per_week,
                actual_final_marks,
                clean_email,
                clean_course,
                clean_year,
                section.strip() or "A",
                clean_roll,
                phone.strip(),
            ),
        )
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def update_student(
    record_id,
    student_id,
    student_name,
    class_name,
    attendance_percentage,
    previous_exam_marks,
    assignment_marks,
    study_hours_per_week,
    actual_final_marks=None,
    email=None,
    course="",
    year_level="",
    section="A",
    roll_number="",
    phone="",
):
    """Update an existing student record in the database."""
    clean_email = email.strip().lower() if email and email.strip() else None
    clean_roll = roll_number.strip() or student_id
    parts = [p.strip() for p in (class_name or "").split(" - ", 1)]
    clean_course = course.strip() or (parts[0] if parts else class_name)
    clean_year = year_level.strip() or (parts[1] if len(parts) > 1 else "")

    conn = get_db_connection()
    try:
        cursor = conn.execute(
            """
            UPDATE students
            SET
                student_id = ?,
                student_name = ?,
                class_name = ?,
                attendance_percentage = ?,
                previous_exam_marks = ?,
                assignment_marks = ?,
                study_hours_per_week = ?,
                actual_final_marks = ?,
                email = COALESCE(?, email),
                course = ?,
                year_level = ?,
                section = ?,
                roll_number = ?,
                phone = ?
            WHERE id = ?
            """,
            (
                student_id,
                student_name,
                class_name,
                attendance_percentage,
                previous_exam_marks,
                assignment_marks,
                study_hours_per_week,
                actual_final_marks,
                clean_email,
                clean_course,
                clean_year,
                section.strip() or "A",
                clean_roll,
                phone.strip(),
                record_id,
            ),
        )
        if cursor.rowcount > 0:
            conn.execute(
                """
                UPDATE users
                SET
                    full_name = ?,
                    email = COALESCE(?, email)
                WHERE student_record_id = ? AND role = 'student'
                """,
                (student_name, clean_email, record_id),
            )
            # Enforce authoritative detail-derived summaries when detail records exist
            _sync_student_attendance_summary(conn, record_id)
            _sync_student_exam_summary(conn, record_id)
            _sync_student_assignment_summary(conn, record_id)
        conn.commit()
        return cursor.rowcount > 0
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def set_student_active(record_id, is_active):
    """Activate or deactivate a student record and sync linked student login account(s)."""
    flag = 1 if is_active else 0
    conn = get_db_connection()
    try:
        cur = conn.execute("UPDATE students SET is_active = ? WHERE id = ?", (flag, record_id))
        conn.execute(
            "UPDATE users SET is_active = ? WHERE student_record_id = ? AND role = 'student'",
            (flag, record_id),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# -------------------- Users & Parent-Student Links --------------------

def get_user_by_username(username):
    """Fetch a user account by username."""
    conn = get_db_connection()
    user = conn.execute(
        "SELECT * FROM users WHERE LOWER(username) = LOWER(?)", (username,)
    ).fetchone()
    conn.close()
    return user


def get_user_by_email(email):
    """Fetch a user account by email address."""
    if not email:
        return None
    conn = get_db_connection()
    user = conn.execute(
        "SELECT * FROM users WHERE LOWER(email) = LOWER(?)", (email.strip(),)
    ).fetchone()
    conn.close()
    return user


def get_user_by_id(user_id):
    """Fetch a user account by primary key ID."""
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return user


def get_all_users():
    """Fetch all user accounts joined with linked student/teacher/parent info (excluding hashes)."""
    conn = get_db_connection()
    users = conn.execute(
        """
        SELECT
            u.id,
            u.username,
            u.email,
            u.full_name,
            u.role,
            u.student_record_id,
            u.is_active,
            u.must_change_password,
            u.created_at,
            s.student_id AS linked_student_id,
            s.student_name AS linked_student_name,
            t.employee_id,
            t.department
        FROM users u
        LEFT JOIN students s ON u.student_record_id = s.id
        LEFT JOIN teachers t ON t.user_id = u.id
        ORDER BY u.id ASC
        """
    ).fetchall()
    conn.close()
    return users


def create_user(
    username,
    password,
    role,
    student_record_id=None,
    email=None,
    full_name="",
    department="Computer Science",
    phone="",
):
    """Create a new user account with a securely hashed password and role profile row."""
    clean_email = email.strip().lower() if email and email.strip() else None
    clean_name = full_name.strip() or username
    conn = get_db_connection()
    try:
        cursor = conn.execute(
            """
            INSERT INTO users (username, password_hash, role, student_record_id, email, full_name, is_active)
            VALUES (?, ?, ?, ?, ?, ?, 1)
            """,
            (username.strip(), hash_password(password), role, student_record_id, clean_email, clean_name),
        )
        new_uid = cursor.lastrowid
        if role == "teacher":
            conn.execute(
                """
                INSERT INTO teachers (user_id, employee_id, full_name, email, department)
                VALUES (?, ?, ?, ?, ?)
                """,
                (new_uid, f"TCH{100 + new_uid}", clean_name, clean_email, department.strip() or "Computer Science"),
            )
        elif role == "parent":
            conn.execute(
                """
                INSERT INTO parents (user_id, full_name, email, phone)
                VALUES (?, ?, ?, ?)
                """,
                (new_uid, clean_name, clean_email, phone.strip()),
            )
        conn.commit()
        return new_uid
    finally:
        conn.close()


def set_user_active(user_id, is_active):
    """Activate or deactivate a user account."""
    conn = get_db_connection()
    try:
        cur = conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (1 if is_active else 0, user_id))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def generate_temporary_password(length=12):
    """Generate a cryptographically random temporary password without exposing any stored secret."""
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "@#$%!&*"
    all_chars = upper + lower + digits + symbols
    chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ] + [secrets.choice(all_chars) for _ in range(max(4, length - 4))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def update_user_password(user_id, new_password, must_change=False):
    """Update a user's PBKDF2-SHA256 hashed password securely and set must_change_password flag."""
    conn = get_db_connection()
    try:
        cur = conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = ? WHERE id = ?",
            (hash_password(new_password), 1 if must_change else 0, user_id),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def link_parent_student(parent_user_id, student_record_id, relationship="Parent"):
    """Validate parent role, student existence, and uniqueness before linking parent to student."""
    conn = get_db_connection()
    try:
        user = conn.execute(
            "SELECT id, role FROM users WHERE id = ?",
            (parent_user_id,),
        ).fetchone()
        if user is None:
            raise ValueError("Selected parent account does not exist.")
        if user["role"] != "parent":
            raise ValueError("Only user accounts with role='parent' can be linked to a student.")

        student = conn.execute(
            "SELECT id FROM students WHERE id = ?",
            (student_record_id,),
        ).fetchone()
        if student is None:
            raise ValueError("Selected student record does not exist.")

        existing = conn.execute(
            """
            SELECT id FROM parent_students
            WHERE parent_user_id = ? AND student_record_id = ?
            """,
            (parent_user_id, student_record_id),
        ).fetchone()
        if existing is not None:
            raise ValueError("Parent account is already linked to this student.")

        clean_rel = str(relationship or "Parent").strip() or "Parent"
        conn.execute(
            """
            INSERT INTO parent_students (parent_user_id, student_record_id, relationship)
            VALUES (?, ?, ?)
            """,
            (parent_user_id, student_record_id, clean_rel),
        )
        conn.commit()
    finally:
        conn.close()


def get_students_for_parent(parent_user_id):
    """Return all student records linked to a parent user account."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT s.*, ps.relationship
        FROM students s
        INNER JOIN parent_students ps ON ps.student_record_id = s.id
        WHERE ps.parent_user_id = ?
        ORDER BY s.id ASC
        """,
        (parent_user_id,),
    ).fetchall()
    conn.close()
    return rows


def get_parent_links_map():
    """Return a dict mapping parent_user_id to a list of linked student summary rows."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT ps.parent_user_id, s.id AS student_record_id, s.student_id, s.student_name
        FROM parent_students ps
        INNER JOIN students s ON s.id = ps.student_record_id
        ORDER BY s.student_id ASC
        """
    ).fetchall()
    conn.close()
    mapping = {}
    for row in rows:
        mapping.setdefault(row["parent_user_id"], []).append(row)
    return mapping


def link_teacher_student(teacher_user_id, student_record_id):
    """Validate teacher role, student existence, and uniqueness before linking teacher to student."""
    conn = get_db_connection()
    try:
        user = conn.execute(
            "SELECT id, role FROM users WHERE id = ?",
            (teacher_user_id,),
        ).fetchone()
        if user is None:
            raise ValueError("Selected teacher account does not exist.")
        if user["role"] != "teacher":
            raise ValueError("Only user accounts with role='teacher' can be authorized for students.")

        student = conn.execute(
            "SELECT id FROM students WHERE id = ?",
            (student_record_id,),
        ).fetchone()
        if student is None:
            raise ValueError("Selected student record does not exist.")

        existing = conn.execute(
            """
            SELECT id FROM teacher_students
            WHERE teacher_user_id = ? AND student_record_id = ?
            """,
            (teacher_user_id, student_record_id),
        ).fetchone()
        if existing is not None:
            raise ValueError("Teacher is already authorized to manage this student.")

        conn.execute(
            """
            INSERT INTO teacher_students (teacher_user_id, student_record_id)
            VALUES (?, ?)
            """,
            (teacher_user_id, student_record_id),
        )
        conn.commit()
    finally:
        conn.close()


def get_students_for_teacher(teacher_user_id):
    """Return only the student records that a teacher is authorized to manage."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT s.*
        FROM students s
        INNER JOIN teacher_students ts ON ts.student_record_id = s.id
        WHERE ts.teacher_user_id = ?
        ORDER BY s.id DESC
        """,
        (teacher_user_id,),
    ).fetchall()
    conn.close()
    return rows


def get_teacher_links_map():
    """Return a dict mapping teacher_user_id to a list of authorized student summary rows."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT ts.teacher_user_id, s.id AS student_record_id, s.student_id, s.student_name
        FROM teacher_students ts
        INNER JOIN students s ON s.id = ts.student_record_id
        ORDER BY s.student_id ASC
        """
    ).fetchall()
    conn.close()
    mapping = {}
    for row in rows:
        mapping.setdefault(row["teacher_user_id"], []).append(row)
    return mapping


def link_teacher_subject(teacher_user_id, subject_id):
    """Validate teacher role, subject existence, and uniqueness before assigning subject."""
    conn = get_db_connection()
    try:
        user = conn.execute(
            "SELECT id, role FROM users WHERE id = ?",
            (teacher_user_id,),
        ).fetchone()
        if user is None:
            raise ValueError("Selected teacher account does not exist.")
        if user["role"] != "teacher":
            raise ValueError("Only user accounts with role='teacher' can be assigned subjects.")

        subject = conn.execute(
            "SELECT id FROM subjects WHERE id = ?",
            (subject_id,),
        ).fetchone()
        if subject is None:
            raise ValueError("Selected subject does not exist.")

        existing = conn.execute(
            """
            SELECT id FROM teacher_subjects
            WHERE teacher_user_id = ? AND subject_id = ?
            """,
            (teacher_user_id, subject_id),
        ).fetchone()
        if existing is not None:
            raise ValueError("Teacher is already assigned to this subject.")

        conn.execute(
            """
            INSERT INTO teacher_subjects (teacher_user_id, subject_id)
            VALUES (?, ?)
            """,
            (teacher_user_id, subject_id),
        )
        conn.commit()
    finally:
        conn.close()


def get_subjects_for_teacher(teacher_user_id):
    """Return only subjects assigned to a teacher."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT sub.*
        FROM subjects sub
        INNER JOIN teacher_subjects ts ON ts.subject_id = sub.id
        WHERE ts.teacher_user_id = ?
        ORDER BY sub.subject_code ASC
        """,
        (teacher_user_id,),
    ).fetchall()
    conn.close()
    return rows


def get_teacher_subject_links_map():
    """Return a dict mapping teacher_user_id to assigned subject rows."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT ts.teacher_user_id, sub.id AS subject_id, sub.subject_code, sub.subject_name
        FROM teacher_subjects ts
        INNER JOIN subjects sub ON sub.id = ts.subject_id
        ORDER BY sub.subject_code ASC
        """
    ).fetchall()
    conn.close()
    mapping = {}
    for row in rows:
        mapping.setdefault(row["teacher_user_id"], []).append(row)
    return mapping


def is_teacher_assigned_subject(teacher_user_id, subject_id):
    """Check whether a teacher is authorized to manage a specific subject."""
    conn = get_db_connection()
    row = conn.execute(
        "SELECT 1 FROM teacher_subjects WHERE teacher_user_id = ? AND subject_id = ?",
        (teacher_user_id, subject_id),
    ).fetchone()
    conn.close()
    return row is not None


def get_assignments_for_student(student_record_id):
    """Return all graded and pending assignments for a student."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT a.*, sub.subject_code, sub.subject_name
        FROM assignments a
        INNER JOIN subjects sub ON sub.id = a.subject_id
        WHERE a.student_record_id = ?
        ORDER BY CASE a.status WHEN 'Pending' THEN 0 WHEN 'Submitted' THEN 1 ELSE 2 END, a.due_date ASC
        """,
        (student_record_id,),
    ).fetchall()
    conn.close()
    return rows


def get_assignments_for_teacher(teacher_user_id):
    """Return assignments scoped to a teacher's authorized students and subjects."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT a.*, s.student_id, s.student_name, sub.subject_code, sub.subject_name
        FROM assignments a
        INNER JOIN students s ON s.id = a.student_record_id
        INNER JOIN subjects sub ON sub.id = a.subject_id
        INNER JOIN teacher_students tst ON tst.student_record_id = a.student_record_id AND tst.teacher_user_id = ?
        INNER JOIN teacher_subjects tsub ON tsub.subject_id = a.subject_id AND tsub.teacher_user_id = ?
        ORDER BY a.id DESC
        """,
        (teacher_user_id, teacher_user_id),
    ).fetchall()
    conn.close()
    return rows


def _sync_student_attendance_summary(conn, student_record_id):
    """Recompute cumulative weighted attendance percentage and sync students.attendance_percentage."""
    row = conn.execute(
        """
        SELECT
            COALESCE(SUM(classes_attended), 0) AS attended,
            COALESCE(SUM(total_classes), 0) AS conducted
        FROM attendance_records
        WHERE student_record_id = ?
        """,
        (student_record_id,),
    ).fetchone()
    if row and int(row["conducted"]) > 0:
        overall_pct = round((int(row["attended"]) / int(row["conducted"])) * 100.0, 1)
        conn.execute(
            "UPDATE students SET attendance_percentage = ? WHERE id = ? AND ABS(COALESCE(attendance_percentage, -1) - ?) > 1e-6",
            (overall_pct, student_record_id, overall_pct),
        )
        return overall_pct
    return None


def _sync_student_exam_summary(conn, student_record_id):
    """Recompute latest exam average percentage across subjects and sync students.previous_exam_marks."""
    latest_exam_avg = conn.execute(
        """
        SELECT ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS avg_pct
        FROM subject_marks sm
        INNER JOIN exams e ON e.id = sm.exam_id
        WHERE sm.student_record_id = ?
          AND sm.exam_id = (
              SELECT sm2.exam_id
              FROM subject_marks sm2
              INNER JOIN exams e2 ON e2.id = sm2.exam_id
              WHERE sm2.student_record_id = ?
              ORDER BY e2.exam_order DESC
              LIMIT 1
          )
        """,
        (student_record_id, student_record_id),
    ).fetchone()
    if latest_exam_avg and latest_exam_avg["avg_pct"] is not None:
        avg_val = float(latest_exam_avg["avg_pct"])
        conn.execute(
            "UPDATE students SET previous_exam_marks = ? WHERE id = ? AND ABS(COALESCE(previous_exam_marks, -1) - ?) > 1e-6",
            (avg_val, student_record_id, avg_val),
        )
        return avg_val
    return None


def _sync_student_assignment_summary(conn, student_record_id):
    """Recompute graded assignment percentage average and sync students.assignment_marks."""
    avg_row = conn.execute(
        """
        SELECT ROUND(AVG((marks_obtained / max_marks) * 100.0), 1) AS avg_assign
        FROM assignments
        WHERE student_record_id = ? AND marks_obtained IS NOT NULL AND max_marks > 0
        """,
        (student_record_id,),
    ).fetchone()
    if avg_row and avg_row["avg_assign"] is not None:
        assign_val = float(avg_row["avg_assign"])
        conn.execute(
            "UPDATE students SET assignment_marks = ? WHERE id = ? AND ABS(COALESCE(assignment_marks, -1) - ?) > 1e-6",
            (assign_val, student_record_id, assign_val),
        )
        return assign_val
    return None


def reconcile_student_academic_summaries(student_record_id=None, conn=None):
    """
    Safely and idempotently reconcile summary columns on students
    (attendance_percentage, previous_exam_marks, assignment_marks) from
    authoritative detail tables (attendance_records, subject_marks, assignments).
    Never modifies detail records or historical predictions.
    """
    owns_conn = conn is None
    if owns_conn:
        conn = get_db_connection()
    try:
        if student_record_id is not None:
            students = conn.execute(
                "SELECT id, student_id, attendance_percentage, previous_exam_marks, assignment_marks FROM students WHERE id = ?",
                (student_record_id,),
            ).fetchall()
        else:
            students = conn.execute(
                "SELECT id, student_id, attendance_percentage, previous_exam_marks, assignment_marks FROM students ORDER BY id ASC"
            ).fetchall()

        changes = []
        updated_students = 0
        for s in students:
            sid = s["id"]
            old_att = float(s["attendance_percentage"]) if s["attendance_percentage"] is not None else None
            old_prev = float(s["previous_exam_marks"]) if s["previous_exam_marks"] is not None else None
            old_assign = float(s["assignment_marks"]) if s["assignment_marks"] is not None else None

            new_att = _sync_student_attendance_summary(conn, sid)
            new_prev = _sync_student_exam_summary(conn, sid)
            new_assign = _sync_student_assignment_summary(conn, sid)

            student_diffs = {}
            if new_att is not None and (old_att is None or abs(old_att - new_att) > 1e-6):
                student_diffs["attendance_percentage"] = (old_att, new_att)
            if new_prev is not None and (old_prev is None or abs(old_prev - new_prev) > 1e-6):
                student_diffs["previous_exam_marks"] = (old_prev, new_prev)
            if new_assign is not None and (old_assign is None or abs(old_assign - new_assign) > 1e-6):
                student_diffs["assignment_marks"] = (old_assign, new_assign)

            if student_diffs:
                updated_students += 1
                changes.append({"id": sid, "student_id": s["student_id"], "diffs": student_diffs})

        if owns_conn:
            conn.commit()
        return {
            "students_checked": len(students),
            "students_updated": updated_students,
            "changes": changes,
        }
    except Exception:
        if owns_conn:
            conn.rollback()
        raise
    finally:
        if owns_conn:
            conn.close()


def get_student_academic_summary(student_record_id):
    """
    Centralized authoritative academic summary reader for one student.
    Returns consistent attendance, assignment completion, and exam/subject aggregates.
    """
    conn = get_db_connection()
    student = conn.execute(
        "SELECT id, attendance_percentage, previous_exam_marks, assignment_marks FROM students WHERE id = ?",
        (student_record_id,),
    ).fetchone()
    att_row = conn.execute(
        """
        SELECT
            COALESCE(SUM(classes_attended), 0) AS attended,
            COALESCE(SUM(total_classes), 0) AS conducted,
            COUNT(id) AS months_count
        FROM attendance_records
        WHERE student_record_id = ?
        """,
        (student_record_id,),
    ).fetchone()
    assign_row = conn.execute(
        """
        SELECT
            COUNT(id) AS total_count,
            COALESCE(SUM(CASE WHEN status = 'Graded' THEN 1 ELSE 0 END), 0) AS graded_count,
            COALESCE(SUM(CASE WHEN status = 'Submitted' THEN 1 ELSE 0 END), 0) AS submitted_count,
            COALESCE(SUM(CASE WHEN status = 'Pending' THEN 1 ELSE 0 END), 0) AS pending_count,
            ROUND(AVG(CASE WHEN marks_obtained IS NOT NULL AND max_marks > 0 THEN (marks_obtained / max_marks) * 100.0 END), 1) AS avg_marks
        FROM assignments
        WHERE student_record_id = ?
        """,
        (student_record_id,),
    ).fetchone()
    exam_row = conn.execute(
        """
        SELECT
            COUNT(DISTINCT exam_id) AS exam_count,
            COUNT(DISTINCT subject_id) AS subject_count
        FROM subject_marks
        WHERE student_record_id = ?
        """,
        (student_record_id,),
    ).fetchone()
    latest_exam_row = conn.execute(
        """
        SELECT ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS avg_pct
        FROM subject_marks sm
        INNER JOIN exams e ON e.id = sm.exam_id
        WHERE sm.student_record_id = ?
          AND sm.exam_id = (
              SELECT sm2.exam_id
              FROM subject_marks sm2
              INNER JOIN exams e2 ON e2.id = sm2.exam_id
              WHERE sm2.student_record_id = ?
              ORDER BY e2.exam_order DESC
              LIMIT 1
          )
        """,
        (student_record_id, student_record_id),
    ).fetchone()
    conn.close()

    attended = int(att_row["attended"])
    conducted = int(att_row["conducted"])
    has_att = int(att_row["months_count"]) > 0 and conducted > 0
    calc_att = round((attended / conducted) * 100.0, 1) if has_att else None
    exact_att = round((attended / conducted) * 100.0, 2) if has_att else None
    latest_exam_avg = (
        float(latest_exam_row["avg_pct"])
        if latest_exam_row and latest_exam_row["avg_pct"] is not None
        else (float(student["previous_exam_marks"]) if student else None)
    )

    total_a = int(assign_row["total_count"])
    completed_a = int(assign_row["graded_count"]) + int(assign_row["submitted_count"])
    completion_rate = round((completed_a / total_a) * 100.0, 1) if total_a > 0 else 0.0

    return {
        "attendance": {
            "has_records": has_att,
            "attended": attended,
            "conducted": conducted,
            "months_count": int(att_row["months_count"]),
            "calculated_percentage": calc_att,
            "exact_percentage": exact_att,
            "official_percentage": float(student["attendance_percentage"]) if student else None,
        },
        "assignment_stats": {
            "total": total_a,
            "graded": int(assign_row["graded_count"]),
            "submitted": int(assign_row["submitted_count"]),
            "pending": int(assign_row["pending_count"]),
            "completed": completed_a,
            "completion_rate": completion_rate,
            "avg_marks": float(assign_row["avg_marks"]) if assign_row["avg_marks"] is not None else (
                float(student["assignment_marks"]) if student else 0.0
            ),
        },
        "exam_count": int(exam_row["exam_count"]),
        "subject_count": int(exam_row["subject_count"]),
        "latest_exam_avg": latest_exam_avg,
    }


def add_or_update_assignment(
    student_record_id,
    subject_id,
    title,
    due_date,
    marks_obtained=None,
    status="Pending",
    max_marks=100.0,
):
    """Create or grade an assignment and sync assignment_submissions and student assignment average atomically."""
    clean_title = " ".join(str(title or "").strip().split())
    if not clean_title:
        raise ValueError("Assignment title is required.")
    if status not in ("Pending", "Submitted", "Graded"):
        raise ValueError("Invalid assignment status.")
    max_val = float(max_marks)
    if max_val <= 0:
        raise ValueError("Maximum assignment marks must be positive.")
    if marks_obtained is not None:
        marks_val = float(marks_obtained)
        if not (0.0 <= marks_val <= max_val):
            raise ValueError(f"Assignment marks must be between 0 and {max_val}.")
        status = "Graded"
    else:
        marks_val = None

    conn = get_db_connection()
    try:
        if conn.execute("SELECT 1 FROM students WHERE id = ?", (student_record_id,)).fetchone() is None:
            raise ValueError("Student record not found.")

        existing = conn.execute(
            """
            SELECT id FROM assignments
            WHERE student_record_id = ? AND subject_id = ? AND LOWER(TRIM(title)) = LOWER(?)
            """,
            (student_record_id, subject_id, clean_title),
        ).fetchone()

        if existing:
            conn.execute(
                """
                UPDATE assignments
                SET due_date = ?, marks_obtained = ?, max_marks = ?, status = ?
                WHERE id = ?
                """,
                (due_date, marks_val, max_val, status, existing["id"]),
            )
            assignment_id = existing["id"]
        else:
            cursor = conn.execute(
                """
                INSERT INTO assignments (
                    student_record_id, subject_id, title, due_date, marks_obtained, max_marks, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (student_record_id, subject_id, clean_title, due_date, marks_val, max_val, status),
            )
            assignment_id = cursor.lastrowid

        sub_row = conn.execute(
            "SELECT id FROM assignment_submissions WHERE assignment_id = ? AND student_record_id = ?",
            (assignment_id, student_record_id),
        ).fetchone()
        if sub_row is not None and status in ("Submitted", "Graded"):
            conn.execute(
                """
                UPDATE assignment_submissions
                SET marks_obtained = ?, status = ?
                WHERE id = ?
                """,
                (marks_val, status, sub_row["id"]),
            )

        _sync_student_assignment_summary(conn, student_record_id)
        conn.commit()
        return assignment_id
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# -------------------- Dashboard & Prediction Queries --------------------

def get_dashboard_stats():
    """Calculate summary statistics from active student records."""
    conn = get_db_connection()
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS total_students,
            COALESCE(ROUND(AVG(previous_exam_marks), 1), 0) AS avg_exam_marks,
            COALESCE(ROUND(AVG(assignment_marks), 1), 0) AS avg_assignment_marks,
            COALESCE(ROUND(AVG(attendance_percentage), 1), 0) AS avg_attendance,
            COALESCE(ROUND(AVG(study_hours_per_week), 1), 0) AS avg_study_hours
        FROM students
        WHERE is_active = 1
        """
    ).fetchone()
    conn.close()
    return {
        "total_students": row["total_students"],
        "avg_exam_marks": row["avg_exam_marks"],
        "avg_assignment_marks": row["avg_assignment_marks"],
        "avg_attendance": row["avg_attendance"],
        "avg_study_hours": row["avg_study_hours"],
    }


def save_prediction(
    student_record_id,
    student_id,
    student_name,
    previous_exam_marks,
    attendance_percentage,
    assignment_marks,
    study_hours_per_week,
    predicted_final_marks,
    performance_status,
    model_name,
    model_version=None,
):
    """Save a generated student performance prediction, model version, and timestamp in SQLite."""
    if not model_version:
        from models.predict import get_active_model_version

        model_version = get_active_model_version()

    conn = get_db_connection()
    try:
        cursor = conn.execute(
            """
            INSERT INTO predictions (
                student_record_id,
                student_id,
                student_name,
                previous_exam_marks,
                attendance_percentage,
                assignment_marks,
                study_hours_per_week,
                predicted_final_marks,
                performance_status,
                model_name,
                model_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                student_record_id,
                student_id,
                student_name,
                previous_exam_marks,
                attendance_percentage,
                assignment_marks,
                study_hours_per_week,
                predicted_final_marks,
                performance_status,
                model_name,
                model_version,
            ),
        )
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def get_prediction_by_id(prediction_id):
    """Fetch a single saved prediction by its primary key ID."""
    conn = get_db_connection()
    prediction = conn.execute(
        "SELECT * FROM predictions WHERE id = ?", (prediction_id,)
    ).fetchone()
    conn.close()
    return prediction


def get_recent_predictions(limit=15):
    """Fetch the most recent predictions ordered newest first."""
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT * FROM predictions ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return rows


def get_predictions_for_student(student_record_id):
    """Fetch all predictions for a given student ordered newest first."""
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT * FROM predictions WHERE student_record_id = ? ORDER BY id DESC",
        (student_record_id,),
    ).fetchall()
    conn.close()
    return rows


def get_latest_predictions_map(model_version=None):
    """
    Return a dict mapping student_record_id to its latest prediction row.
    When model_version is provided, only predictions matching that version are considered.
    """
    conn = get_db_connection()
    if model_version:
        rows = conn.execute(
            """
            SELECT p.*
            FROM predictions p
            INNER JOIN (
                SELECT student_record_id, MAX(id) AS max_id
                FROM predictions
                WHERE model_version = ?
                GROUP BY student_record_id
            ) latest ON p.id = latest.max_id
            ORDER BY p.id DESC
            """,
            (model_version,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT p.*
            FROM predictions p
            INNER JOIN (
                SELECT student_record_id, MAX(id) AS max_id
                FROM predictions
                GROUP BY student_record_id
            ) latest ON p.id = latest.max_id
            ORDER BY p.id DESC
            """
        ).fetchall()
    conn.close()
    return {row["student_record_id"]: row for row in rows}


# -------------------- Subjects, Exams, Subject Marks & Attendance --------------------

def get_all_subjects():
    """Fetch all academic subjects ordered by code."""
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM subjects ORDER BY subject_code ASC").fetchall()
    conn.close()
    return rows


def add_subject(subject_code, subject_name):
    """Insert a new subject into the database."""
    conn = get_db_connection()
    try:
        cur = conn.execute(
            "INSERT INTO subjects (subject_code, subject_name) VALUES (?, ?)",
            (subject_code.strip().upper(), subject_name.strip()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def get_all_courses():
    """Fetch all registered courses and class sections."""
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM courses ORDER BY class_name ASC").fetchall()
    conn.close()
    return rows


def add_course(course_code, course_name, class_name):
    """Insert a new course/class record into the database."""
    conn = get_db_connection()
    try:
        cur = conn.execute(
            "INSERT INTO courses (course_code, course_name, class_name) VALUES (?, ?, ?)",
            (course_code.strip().upper(), course_name.strip(), class_name.strip()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def submit_student_assignment(assignment_id, student_record_id, submission_notes=""):
    """Record a student assignment submission without letting students alter marks or due dates."""
    conn = get_db_connection()
    try:
        existing = conn.execute(
            "SELECT id, status FROM assignments WHERE id = ? AND student_record_id = ?",
            (assignment_id, student_record_id),
        ).fetchone()
        if existing is None:
            return False, "Assignment record not found."
        if existing["status"] == "Graded":
            return False, "Graded assignments cannot be modified."

        conn.execute(
            """
            INSERT INTO assignment_submissions (assignment_id, student_record_id, submission_notes, status)
            VALUES (?, ?, ?, 'Submitted')
            ON CONFLICT(assignment_id, student_record_id)
            DO UPDATE SET submission_notes = excluded.submission_notes, submitted_at = CURRENT_TIMESTAMP
            """,
            (assignment_id, student_record_id, submission_notes.strip()),
        )
        conn.execute(
            "UPDATE assignments SET status = 'Submitted' WHERE id = ? AND student_record_id = ?",
            (assignment_id, student_record_id),
        )
        conn.commit()
        return True, "Assignment submitted successfully."
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def save_chatbot_turn(user_id, student_record_id, context_label, question, reply):
    """Persist a chatbot Q&A turn in SQLite for the authenticated user."""
    conn = get_db_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO chatbot_conversations (user_id, student_record_id, context_label, question, reply)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, student_record_id, context_label, question, reply),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def get_chatbot_history_for_user(user_id, limit=15):
    """Retrieve persisted chatbot turns for one user ordered oldest-to-newest."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT * FROM chatbot_conversations
        WHERE user_id = ?
        ORDER BY id DESC
        LIMIT ?
        """,
        (user_id, limit),
    ).fetchall()
    conn.close()
    return list(reversed(rows))


def clear_chatbot_history_for_user(user_id):
    """Delete persisted chatbot conversation history for one user."""
    conn = get_db_connection()
    try:
        conn.execute("DELETE FROM chatbot_conversations WHERE user_id = ?", (user_id,))
        conn.commit()
    finally:
        conn.close()


def get_all_exams():
    """Fetch all exam terms ordered chronologically."""
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM exams ORDER BY exam_order ASC").fetchall()
    conn.close()
    return rows


def upsert_subject_mark(student_record_id, subject_id, exam_id, marks_obtained, max_marks=100.0):
    """Validate and insert/update a student's mark for a subject and exam, then sync exam average atomically."""
    max_val = float(max_marks)
    marks_val = float(marks_obtained)
    if max_val <= 0:
        raise ValueError("Maximum marks must be positive.")
    if not (0.0 <= marks_val <= max_val):
        raise ValueError(f"Marks obtained must be between 0 and {max_val}.")

    conn = get_db_connection()
    try:
        if conn.execute("SELECT 1 FROM students WHERE id = ?", (student_record_id,)).fetchone() is None:
            raise ValueError("Student record not found.")

        conn.execute(
            """
            INSERT INTO subject_marks (student_record_id, subject_id, exam_id, marks_obtained, max_marks)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(student_record_id, subject_id, exam_id)
            DO UPDATE SET
                marks_obtained = excluded.marks_obtained,
                max_marks = excluded.max_marks,
                recorded_at = CURRENT_TIMESTAMP
            """,
            (student_record_id, subject_id, exam_id, marks_val, max_val),
        )
        _sync_student_exam_summary(conn, student_record_id)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_student_subject_marks(student_record_id):
    """Return detailed subject marks across exams for a student."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT
            sm.id,
            sm.marks_obtained,
            sm.max_marks,
            ROUND((sm.marks_obtained / sm.max_marks) * 100.0, 1) AS percentage,
            sm.recorded_at,
            sub.id AS subject_id,
            sub.subject_code,
            sub.subject_name,
            e.id AS exam_id,
            e.exam_name,
            e.exam_order,
            e.exam_date
        FROM subject_marks sm
        INNER JOIN subjects sub ON sub.id = sm.subject_id
        INNER JOIN exams e ON e.id = sm.exam_id
        WHERE sm.student_record_id = ?
        ORDER BY e.exam_order ASC, sub.subject_code ASC
        """,
        (student_record_id,),
    ).fetchall()
    conn.close()
    return rows


def get_student_subject_summary(student_record_id):
    """Return average percentage per subject across exams for a student."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT
            sub.id AS subject_id,
            sub.subject_code,
            sub.subject_name,
            ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS avg_percentage,
            COUNT(sm.id) AS exam_count,
            MAX(e.exam_order) AS latest_order
        FROM subject_marks sm
        INNER JOIN subjects sub ON sub.id = sm.subject_id
        INNER JOIN exams e ON e.id = sm.exam_id
        WHERE sm.student_record_id = ?
        GROUP BY sub.id, sub.subject_code, sub.subject_name
        ORDER BY avg_percentage DESC
        """,
        (student_record_id,),
    ).fetchall()
    conn.close()
    return rows


def get_student_exam_history(student_record_id):
    """Return average percentage per exam ordered chronologically for a student."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT
            e.id AS exam_id,
            e.exam_name,
            e.exam_order,
            e.exam_date,
            ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS avg_percentage,
            COUNT(sm.id) AS subject_count
        FROM subject_marks sm
        INNER JOIN exams e ON e.id = sm.exam_id
        WHERE sm.student_record_id = ?
        GROUP BY e.id, e.exam_name, e.exam_order, e.exam_date
        ORDER BY e.exam_order ASC
        """,
        (student_record_id,),
    ).fetchall()
    conn.close()
    return rows


def get_class_subject_averages(class_name=None):
    """Return average percentage per subject across a class or all active students."""
    conn = get_db_connection()
    if class_name:
        rows = conn.execute(
            """
            SELECT
                sub.id AS subject_id,
                sub.subject_code,
                sub.subject_name,
                ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS class_avg
            FROM subject_marks sm
            INNER JOIN subjects sub ON sub.id = sm.subject_id
            INNER JOIN students s ON s.id = sm.student_record_id
            WHERE s.class_name = ? AND s.is_active = 1
            GROUP BY sub.id, sub.subject_code, sub.subject_name
            ORDER BY sub.subject_code ASC
            """,
            (class_name,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT
                sub.id AS subject_id,
                sub.subject_code,
                sub.subject_name,
                ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS class_avg
            FROM subject_marks sm
            INNER JOIN subjects sub ON sub.id = sm.subject_id
            INNER JOIN students s ON s.id = sm.student_record_id
            WHERE s.is_active = 1
            GROUP BY sub.id, sub.subject_code, sub.subject_name
            ORDER BY sub.subject_code ASC
            """
        ).fetchall()
    conn.close()
    return rows


def get_class_exam_averages(class_name=None):
    """Return average percentage per exam across a class or all active students."""
    conn = get_db_connection()
    if class_name:
        rows = conn.execute(
            """
            SELECT
                e.id AS exam_id,
                e.exam_name,
                e.exam_order,
                ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS class_avg
            FROM subject_marks sm
            INNER JOIN exams e ON e.id = sm.exam_id
            INNER JOIN students s ON s.id = sm.student_record_id
            WHERE s.class_name = ? AND s.is_active = 1
            GROUP BY e.id, e.exam_name, e.exam_order
            ORDER BY e.exam_order ASC
            """,
            (class_name,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT
                e.id AS exam_id,
                e.exam_name,
                e.exam_order,
                ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS class_avg
            FROM subject_marks sm
            INNER JOIN exams e ON e.id = sm.exam_id
            INNER JOIN students s ON s.id = sm.student_record_id
            WHERE s.is_active = 1
            GROUP BY e.id, e.exam_name, e.exam_order
            ORDER BY e.exam_order ASC
            """
        ).fetchall()
    conn.close()
    return rows


def get_student_attendance(student_record_id):
    """Fetch official total classes, attended classes, and stored/calculated overall percentage for one student."""
    conn = get_db_connection()
    student = conn.execute(
        "SELECT id, student_id, student_name, attendance_percentage FROM students WHERE id = ?",
        (student_record_id,),
    ).fetchone()
    row = conn.execute(
        """
        SELECT
            COALESCE(SUM(classes_attended), 0) AS attended,
            COALESCE(SUM(total_classes), 0) AS conducted,
            COUNT(id) AS months_count
        FROM attendance_records
        WHERE student_record_id = ?
        """,
        (student_record_id,),
    ).fetchone()
    conn.close()
    attended = int(row["attended"])
    conducted = int(row["conducted"])
    has_records = int(row["months_count"]) > 0 and conducted > 0
    return {
        "has_records": has_records,
        "attended": attended,
        "conducted": conducted,
        "months_count": int(row["months_count"]),
        "calculated_percentage": round((attended / conducted) * 100.0, 1) if has_records else None,
        "exact_percentage": round((attended / conducted) * 100.0, 2) if has_records else None,
        "official_percentage": float(student["attendance_percentage"]) if student else None,
    }


def get_student_attendance_trend(student_record_id):
    """Return monthly attendance trend for a student."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT * FROM attendance_records
        WHERE student_record_id = ?
        ORDER BY month_order ASC
        """,
        (student_record_id,),
    ).fetchall()
    conn.close()
    return rows


def get_overall_attendance_trend():
    """Return average monthly attendance trend across all active students."""
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT
            ar.month_label,
            ar.month_order,
            ROUND(AVG(ar.attendance_percentage), 1) AS avg_attendance
        FROM attendance_records ar
        INNER JOIN students s ON s.id = ar.student_record_id
        WHERE s.is_active = 1
        GROUP BY ar.month_label, ar.month_order
        ORDER BY ar.month_order ASC
        """
    ).fetchall()
    conn.close()
    return rows


def upsert_attendance_record(student_record_id, month_label, month_order, classes_attended, total_classes):
    """
    Validate and insert/update a monthly attendance entry, preventing case-insensitive
    duplicates and syncing cumulative overall attendance into students.attendance_percentage.
    """
    clean_month = " ".join(str(month_label or "").strip().split())
    if not clean_month:
        raise ValueError("Month label is required.")
    attended = int(classes_attended)
    conducted = int(total_classes)
    if conducted <= 0 or attended < 0 or attended > conducted:
        raise ValueError("Classes attended must be between 0 and total conducted classes.")

    pct = round((attended / conducted) * 100.0, 1)
    conn = get_db_connection()
    try:
        if conn.execute("SELECT 1 FROM students WHERE id = ?", (student_record_id,)).fetchone() is None:
            raise ValueError("Student record not found.")

        existing = conn.execute(
            """
            SELECT id FROM attendance_records
            WHERE student_record_id = ? AND LOWER(TRIM(month_label)) = LOWER(?)
            """,
            (student_record_id, clean_month),
        ).fetchone()

        if existing:
            conn.execute(
                """
                UPDATE attendance_records
                SET month_label = ?, month_order = ?, classes_attended = ?, total_classes = ?, attendance_percentage = ?
                WHERE id = ?
                """,
                (clean_month, int(month_order), attended, conducted, pct, existing["id"]),
            )
        else:
            conn.execute(
                """
                INSERT INTO attendance_records (
                    student_record_id, month_label, month_order, classes_attended, total_classes, attendance_percentage
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (student_record_id, clean_month, int(month_order), attended, conducted, pct),
            )

        overall_pct = _sync_student_attendance_summary(conn, student_record_id)
        conn.commit()
        return overall_pct if overall_pct is not None else pct
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_bulk_student_subject_summaries(student_ids=None):
    """Fetch subject averages for multiple students in a single query, keyed by student_record_id."""
    conn = get_db_connection()
    try:
        if student_ids is not None:
            ids = [int(i) for i in student_ids]
            if not ids:
                return {}
            placeholders = ",".join("?" for _ in ids)
            rows = conn.execute(
                f"""
                SELECT
                    sm.student_record_id,
                    sub.id AS subject_id,
                    sub.subject_code,
                    sub.subject_name,
                    ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS avg_percentage,
                    COUNT(sm.id) AS exam_count,
                    MAX(e.exam_order) AS latest_order
                FROM subject_marks sm
                INNER JOIN subjects sub ON sub.id = sm.subject_id
                INNER JOIN exams e ON e.id = sm.exam_id
                WHERE sm.student_record_id IN ({placeholders})
                GROUP BY sm.student_record_id, sub.id, sub.subject_code, sub.subject_name
                ORDER BY sm.student_record_id ASC, avg_percentage DESC
                """,
                ids,
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT
                    sm.student_record_id,
                    sub.id AS subject_id,
                    sub.subject_code,
                    sub.subject_name,
                    ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS avg_percentage,
                    COUNT(sm.id) AS exam_count,
                    MAX(e.exam_order) AS latest_order
                FROM subject_marks sm
                INNER JOIN subjects sub ON sub.id = sm.subject_id
                INNER JOIN exams e ON e.id = sm.exam_id
                GROUP BY sm.student_record_id, sub.id, sub.subject_code, sub.subject_name
                ORDER BY sm.student_record_id ASC, avg_percentage DESC
                """
            ).fetchall()
        grouped = {}
        for row in rows:
            grouped.setdefault(row["student_record_id"], []).append(row)
        return grouped
    finally:
        conn.close()


def get_bulk_student_exam_histories(student_ids=None):
    """Fetch exam-wise averages for multiple students in a single query, keyed by student_record_id."""
    conn = get_db_connection()
    try:
        if student_ids is not None:
            ids = [int(i) for i in student_ids]
            if not ids:
                return {}
            placeholders = ",".join("?" for _ in ids)
            rows = conn.execute(
                f"""
                SELECT
                    sm.student_record_id,
                    e.id AS exam_id,
                    e.exam_name,
                    e.exam_order,
                    e.exam_date,
                    ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS avg_percentage,
                    COUNT(sm.id) AS subject_count
                FROM subject_marks sm
                INNER JOIN exams e ON e.id = sm.exam_id
                WHERE sm.student_record_id IN ({placeholders})
                GROUP BY sm.student_record_id, e.id, e.exam_name, e.exam_order, e.exam_date
                ORDER BY sm.student_record_id ASC, e.exam_order ASC
                """,
                ids,
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT
                    sm.student_record_id,
                    e.id AS exam_id,
                    e.exam_name,
                    e.exam_order,
                    e.exam_date,
                    ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS avg_percentage,
                    COUNT(sm.id) AS subject_count
                FROM subject_marks sm
                INNER JOIN exams e ON e.id = sm.exam_id
                GROUP BY sm.student_record_id, e.id, e.exam_name, e.exam_order, e.exam_date
                ORDER BY sm.student_record_id ASC, e.exam_order ASC
                """
            ).fetchall()
        grouped = {}
        for row in rows:
            grouped.setdefault(row["student_record_id"], []).append(row)
        return grouped
    finally:
        conn.close()


def get_student_portal_bundle(student_record_id, class_name=None):
    """
    Fetch all single-student portal queries (predictions, subject summary, exam history,
    attendance trend, assignments, exams, class averages, and academic summary)
    over ONE shared SQLite connection to eliminate N-connection overhead.
    """
    conn = get_db_connection()
    try:
        student = conn.execute(
            "SELECT id, attendance_percentage, previous_exam_marks, assignment_marks FROM students WHERE id = ?",
            (student_record_id,),
        ).fetchone()
        predictions = conn.execute(
            "SELECT * FROM predictions WHERE student_record_id = ? ORDER BY id DESC",
            (student_record_id,),
        ).fetchall()
        subject_summary = conn.execute(
            """
            SELECT
                sub.id AS subject_id,
                sub.subject_code,
                sub.subject_name,
                ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS avg_percentage,
                COUNT(sm.id) AS exam_count,
                MAX(e.exam_order) AS latest_order
            FROM subject_marks sm
            INNER JOIN subjects sub ON sub.id = sm.subject_id
            INNER JOIN exams e ON e.id = sm.exam_id
            WHERE sm.student_record_id = ?
            GROUP BY sub.id, sub.subject_code, sub.subject_name
            ORDER BY avg_percentage DESC
            """,
            (student_record_id,),
        ).fetchall()
        exam_history = conn.execute(
            """
            SELECT
                e.id AS exam_id,
                e.exam_name,
                e.exam_order,
                e.exam_date,
                ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS avg_percentage,
                COUNT(sm.id) AS subject_count
            FROM subject_marks sm
            INNER JOIN exams e ON e.id = sm.exam_id
            WHERE sm.student_record_id = ?
            GROUP BY e.id, e.exam_name, e.exam_order, e.exam_date
            ORDER BY e.exam_order ASC
            """,
            (student_record_id,),
        ).fetchall()
        attendance_trend = conn.execute(
            "SELECT * FROM attendance_records WHERE student_record_id = ? ORDER BY month_order ASC",
            (student_record_id,),
        ).fetchall()
        assignments = conn.execute(
            """
            SELECT a.*, sub.subject_code, sub.subject_name
            FROM assignments a
            INNER JOIN subjects sub ON sub.id = a.subject_id
            WHERE a.student_record_id = ?
            ORDER BY CASE a.status WHEN 'Pending' THEN 0 WHEN 'Submitted' THEN 1 ELSE 2 END, a.due_date ASC
            """,
            (student_record_id,),
        ).fetchall()
        upcoming_exams = conn.execute("SELECT * FROM exams ORDER BY exam_order ASC").fetchall()

        if class_name:
            class_subject_avgs = conn.execute(
                """
                SELECT sub.id AS subject_id, sub.subject_code, sub.subject_name,
                       ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS class_avg
                FROM subject_marks sm
                INNER JOIN subjects sub ON sub.id = sm.subject_id
                INNER JOIN students s ON s.id = sm.student_record_id
                WHERE s.class_name = ? AND s.is_active = 1
                GROUP BY sub.id, sub.subject_code, sub.subject_name
                ORDER BY sub.subject_code ASC
                """,
                (class_name,),
            ).fetchall()
            class_exam_avgs = conn.execute(
                """
                SELECT e.id AS exam_id, e.exam_name, e.exam_order,
                       ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS class_avg
                FROM subject_marks sm
                INNER JOIN exams e ON e.id = sm.exam_id
                INNER JOIN students s ON s.id = sm.student_record_id
                WHERE s.class_name = ? AND s.is_active = 1
                GROUP BY e.id, e.exam_name, e.exam_order
                ORDER BY e.exam_order ASC
                """,
                (class_name,),
            ).fetchall()
        else:
            class_subject_avgs = conn.execute(
                """
                SELECT sub.id AS subject_id, sub.subject_code, sub.subject_name,
                       ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS class_avg
                FROM subject_marks sm
                INNER JOIN subjects sub ON sub.id = sm.subject_id
                INNER JOIN students s ON s.id = sm.student_record_id
                WHERE s.is_active = 1
                GROUP BY sub.id, sub.subject_code, sub.subject_name
                ORDER BY sub.subject_code ASC
                """
            ).fetchall()
            class_exam_avgs = conn.execute(
                """
                SELECT e.id AS exam_id, e.exam_name, e.exam_order,
                       ROUND(AVG((sm.marks_obtained / sm.max_marks) * 100.0), 1) AS class_avg
                FROM subject_marks sm
                INNER JOIN exams e ON e.id = sm.exam_id
                INNER JOIN students s ON s.id = sm.student_record_id
                WHERE s.is_active = 1
                GROUP BY e.id, e.exam_name, e.exam_order
                ORDER BY e.exam_order ASC
                """
            ).fetchall()

        attended = sum(int(r["classes_attended"]) for r in attendance_trend)
        conducted = sum(int(r["total_classes"]) for r in attendance_trend)
        months_count = len(attendance_trend)
        has_att = months_count > 0 and conducted > 0
        calc_att = round((attended / conducted) * 100.0, 1) if has_att else None
        exact_att = round((attended / conducted) * 100.0, 2) if has_att else None

        total_a = len(assignments)
        graded_a = [a for a in assignments if a["status"] == "Graded"]
        sub_a = sum(1 for a in assignments if a["status"] == "Submitted")
        pend_a = sum(1 for a in assignments if a["status"] == "Pending")
        completed_a = len(graded_a) + sub_a
        graded_pcts = [
            (float(a["marks_obtained"]) / float(a["max_marks"])) * 100.0
            for a in assignments
            if a["marks_obtained"] is not None and float(a["max_marks"]) > 0
        ]
        avg_assign = round(sum(graded_pcts) / len(graded_pcts), 1) if graded_pcts else (
            float(student["assignment_marks"]) if student else 0.0
        )

        academic_summary = {
            "attendance": {
                "has_records": has_att,
                "attended": attended,
                "conducted": conducted,
                "months_count": months_count,
                "calculated_percentage": calc_att,
                "exact_percentage": exact_att,
                "official_percentage": float(student["attendance_percentage"]) if student else None,
            },
            "assignment_stats": {
                "total": total_a,
                "graded": len(graded_a),
                "submitted": sub_a,
                "pending": pend_a,
                "completed": completed_a,
                "completion_rate": round((completed_a / total_a) * 100.0, 1) if total_a > 0 else 0.0,
                "avg_marks": avg_assign,
            },
            "exam_count": len(exam_history),
            "subject_count": len(subject_summary),
            "latest_exam_avg": float(exam_history[-1]["avg_percentage"]) if exam_history else (
                float(student["previous_exam_marks"]) if student else None
            ),
        }

        return {
            "predictions": predictions,
            "subject_summary": subject_summary,
            "exam_history": exam_history,
            "attendance_trend": attendance_trend,
            "assignments": assignments,
            "upcoming_exams": upcoming_exams,
            "class_subject_avgs": class_subject_avgs,
            "class_exam_avgs": class_exam_avgs,
            "academic_summary": academic_summary,
        }
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    print(f"Database initialized and migrated at: {DB_PATH}")
