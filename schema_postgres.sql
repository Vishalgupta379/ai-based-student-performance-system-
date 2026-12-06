-- EduPredict Production PostgreSQL Schema Blueprint
-- Runtime Backend Note: EduPredict currently executes on SQLite (student_performance.db via sqlite3);
-- PostgreSQL (psycopg/psycopg2) is NOT configured in the runtime driver or requirements.txt.
-- Keep this DDL blueprint synchronized with SQLite migrations for future PostgreSQL deployment.

CREATE TABLE courses (
    id SERIAL PRIMARY KEY,
    course_code VARCHAR(32) UNIQUE NOT NULL,
    course_name VARCHAR(120) NOT NULL,
    class_name VARCHAR(120) UNIQUE NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE students (
    id SERIAL PRIMARY KEY,
    student_id VARCHAR(32) UNIQUE NOT NULL,
    student_name VARCHAR(150) NOT NULL,
    class_name VARCHAR(120) NOT NULL,
    email VARCHAR(255) UNIQUE,
    course VARCHAR(120) DEFAULT '',
    year_level VARCHAR(64) DEFAULT '',
    section VARCHAR(16) DEFAULT 'A',
    roll_number VARCHAR(64) DEFAULT '',
    phone VARCHAR(32) DEFAULT '',
    attendance_percentage DOUBLE PRECISION NOT NULL,
    previous_exam_marks DOUBLE PRECISION NOT NULL,
    assignment_marks DOUBLE PRECISION NOT NULL,
    study_hours_per_week DOUBLE PRECISION NOT NULL,
    actual_final_marks DOUBLE PRECISION DEFAULT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(80) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role VARCHAR(20) NOT NULL CHECK (role IN ('admin', 'teacher', 'student', 'parent')),
    student_record_id INTEGER REFERENCES students(id) ON DELETE SET NULL,
    email VARCHAR(255) UNIQUE,
    full_name VARCHAR(150) DEFAULT '',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE teachers (
    id SERIAL PRIMARY KEY,
    user_id INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    employee_id VARCHAR(32) UNIQUE NOT NULL,
    full_name VARCHAR(150) NOT NULL,
    email VARCHAR(255) UNIQUE,
    department VARCHAR(120) DEFAULT 'Computer Science',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE parents (
    id SERIAL PRIMARY KEY,
    user_id INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    full_name VARCHAR(150) NOT NULL,
    email VARCHAR(255) UNIQUE,
    phone VARCHAR(32) DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE parent_students (
    id SERIAL PRIMARY KEY,
    parent_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    student_record_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    relationship VARCHAR(64) DEFAULT 'Parent',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(parent_user_id, student_record_id)
);

CREATE TABLE teacher_students (
    id SERIAL PRIMARY KEY,
    teacher_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    student_record_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(teacher_user_id, student_record_id)
);

CREATE TABLE subjects (
    id SERIAL PRIMARY KEY,
    subject_code VARCHAR(32) UNIQUE NOT NULL,
    subject_name VARCHAR(150) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE teacher_subjects (
    id SERIAL PRIMARY KEY,
    teacher_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(teacher_user_id, subject_id)
);

CREATE TABLE exams (
    id SERIAL PRIMARY KEY,
    exam_name VARCHAR(120) UNIQUE NOT NULL,
    exam_order INTEGER NOT NULL,
    exam_date DATE NOT NULL
);

CREATE TABLE subject_marks (
    id SERIAL PRIMARY KEY,
    student_record_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
    exam_id INTEGER NOT NULL REFERENCES exams(id) ON DELETE CASCADE,
    marks_obtained DOUBLE PRECISION NOT NULL,
    max_marks DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(student_record_id, subject_id, exam_id)
);

CREATE TABLE attendance_records (
    id SERIAL PRIMARY KEY,
    student_record_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    month_label VARCHAR(32) NOT NULL,
    month_order INTEGER NOT NULL,
    classes_attended INTEGER NOT NULL,
    total_classes INTEGER NOT NULL,
    attendance_percentage DOUBLE PRECISION NOT NULL,
    UNIQUE(student_record_id, month_label)
);

CREATE TABLE assignments (
    id SERIAL PRIMARY KEY,
    student_record_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
    title VARCHAR(200) NOT NULL,
    due_date DATE NOT NULL,
    marks_obtained DOUBLE PRECISION DEFAULT NULL,
    max_marks DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    status VARCHAR(20) NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Submitted', 'Graded')),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE assignment_submissions (
    id SERIAL PRIMARY KEY,
    assignment_id INTEGER NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    student_record_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    submission_notes TEXT DEFAULT '',
    submitted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    marks_obtained DOUBLE PRECISION DEFAULT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'Submitted' CHECK (status IN ('Submitted', 'Graded')),
    UNIQUE(assignment_id, student_record_id)
);

CREATE TABLE predictions (
    id SERIAL PRIMARY KEY,
    student_record_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
    student_id VARCHAR(32) NOT NULL,
    student_name VARCHAR(150) NOT NULL,
    previous_exam_marks DOUBLE PRECISION NOT NULL,
    attendance_percentage DOUBLE PRECISION NOT NULL,
    assignment_marks DOUBLE PRECISION NOT NULL,
    study_hours_per_week DOUBLE PRECISION NOT NULL,
    predicted_final_marks DOUBLE PRECISION NOT NULL,
    performance_status VARCHAR(64) NOT NULL,
    model_name VARCHAR(120) NOT NULL,
    model_version VARCHAR(120) NOT NULL DEFAULT '',
    predicted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE chatbot_conversations (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    student_record_id INTEGER REFERENCES students(id) ON DELETE SET NULL,
    context_label VARCHAR(120) DEFAULT '',
    question TEXT NOT NULL,
    reply TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_subject_marks_student ON subject_marks(student_record_id, exam_id);
CREATE INDEX IF NOT EXISTS idx_attendance_records_student ON attendance_records(student_record_id, month_order);
CREATE UNIQUE INDEX IF NOT EXISTS idx_attendance_student_month_ci ON attendance_records(student_record_id, LOWER(TRIM(month_label)));
CREATE INDEX IF NOT EXISTS idx_assignments_student_subject ON assignments(student_record_id, subject_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_assignments_unique_ci ON assignments(student_record_id, subject_id, LOWER(TRIM(title)));
CREATE INDEX IF NOT EXISTS idx_assignment_submissions_assignment ON assignment_submissions(assignment_id, student_record_id);
CREATE INDEX IF NOT EXISTS idx_predictions_student_version ON predictions(student_record_id, model_version, id);
