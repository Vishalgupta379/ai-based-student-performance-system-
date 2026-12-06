"""
EduPredict Phase 6.1 Permanent Automated Integration Test Suite.

Runs against an isolated temporary SQLite database (never touching the
production student_performance.db) and verifies:
  1. Role-based access isolation (Student, Parent, Multi-child Parent, Teacher, Admin)
  2. Cross-portal mark, attendance, and assignment synchronization
  3. Relationship link validation (parent/teacher roles, student existence, duplicates)
  4. CSRF enforcement and POST-only logout clearing session state
  5. HTTP security headers (CSP compatibility + HTTPS-conditional HSTS)
  6. Centralized DB_PATH consistency across arbitrary working directories
  7. Production WSGI enforcement (no silent wsgiref fallback in production)
"""

import builtins
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROD_DB_PATH = (PROJECT_ROOT / "student_performance.db").resolve()


@pytest.fixture(scope="session")
def isolated_env(tmp_path_factory):
    """Configure an isolated temporary SQLite database before importing EduPredict."""
    tmp_dir = tmp_path_factory.mktemp("edupredict_phase6_1")
    tmp_db = (tmp_dir / "isolated_student_performance.db").resolve()

    os.environ["EDUPREDICT_ENV"] = "testing"
    os.environ["EDUPREDICT_DB_PATH"] = str(tmp_db)
    os.environ["FLASK_HTTPS"] = "false"

    if str(PROJECT_ROOT) not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT))

    import config
    import database
    import app as edupredict_app

    assert Path(database.DB_PATH).resolve() == tmp_db
    assert Path(edupredict_app.app.config["DB_PATH"]).resolve() == tmp_db
    assert tmp_db != PROD_DB_PATH

    return {
        "tmp_db": tmp_db,
        "config": config,
        "database": database,
        "app_module": edupredict_app,
        "flask_app": edupredict_app.app,
    }


@pytest.fixture()
def app_ctx(isolated_env):
    """Return isolated Flask app and database module."""
    flask_app = isolated_env["flask_app"]
    flask_app.config["TESTING"] = True
    return isolated_env["flask_app"], isolated_env["database"]


def _extract_csrf(html_bytes):
    text = html_bytes.decode("utf-8", errors="ignore")
    meta = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', text)
    if meta:
        return meta.group(1)
    hidden = re.search(r'name="csrf_token"\s+value="([^"]+)"', text)
    assert hidden, "CSRF token not found in HTML response"
    return hidden.group(1)


def _login_as(client, role, username, password):
    login_page = client.get(f"/{role}/login")
    assert login_page.status_code == 200
    csrf = _extract_csrf(login_page.data)
    resp = client.post(
        f"/{role}/login",
        data={
            "csrf_token": csrf,
            "username": username,
            "password": password,
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302, f"Login failed for {username} ({role}): {resp.status_code}"
    return client


def _get_csrf(client, path="/dashboard"):
    resp = client.get(path, follow_redirects=True)
    assert resp.status_code == 200
    return _extract_csrf(resp.data)


def test_student_sees_only_own_records(app_ctx):
    flask_app, db = app_ctx
    client = flask_app.test_client()
    _login_as(client, "student", "stu101", "student123")

    assert client.get("/student/dashboard").status_code == 200
    assert client.get("/student/progress").status_code == 200
    assert client.get("/student/subjects").status_code == 200
    assert client.get("/student/attendance").status_code == 200

    own = db.get_student_by_student_id("STU101")
    other = db.get_student_by_student_id("STU102")
    assert client.get(f"/students/{own['id']}").status_code == 200
    assert client.get(f"/students/{other['id']}").status_code == 403
    assert client.get(f"/analytics?student_id={own['id']}&compare_id={other['id']}").status_code == 403
    assert client.get("/api/simulator/student/STU101").status_code == 200
    assert client.get("/api/simulator/student/STU102").status_code == 403
    assert client.get("/admin/dashboard").status_code == 403
    assert client.get("/teacher/dashboard").status_code == 403
    assert client.get("/parent/dashboard").status_code == 403


def test_parent_sees_linked_children_only_and_can_switch_children(app_ctx):
    flask_app, db = app_ctx
    parent1 = db.get_user_by_username("parent1")
    stu101 = db.get_student_by_student_id("STU101")
    stu102 = db.get_student_by_student_id("STU102")
    stu103 = db.get_student_by_student_id("STU103")

    client = flask_app.test_client()
    _login_as(client, "parent", "parent1", "parent123")

    # Initially linked to STU101 only
    dash = client.get("/parent/dashboard")
    assert dash.status_code == 200
    assert b"Aarav Sharma" in dash.data
    assert client.get(f"/students/{stu101['id']}").status_code == 200
    assert client.get(f"/students/{stu102['id']}").status_code == 403
    assert client.get("/parent/dashboard?student_id=STU102").status_code == 403

    # Link a second child (STU102) cleanly and test multi-child switching
    db.link_parent_student(parent1["id"], stu102["id"], relationship="Guardian")
    dash_multi = client.get("/parent/dashboard")
    assert dash_multi.status_code == 200
    assert b'id="childSelector"' in dash_multi.data
    assert b"STU101" in dash_multi.data
    assert b"STU102" in dash_multi.data

    switched = client.get("/parent/dashboard?student_id=STU102")
    assert switched.status_code == 200
    assert b"Priya Patel" in switched.data

    # Also verify parent can sign in via email address cleanly on /parent/login
    email_client = flask_app.test_client()
    _login_as(email_client, "parent", "parent1@edupredict.edu", "parent123")
    assert email_client.get("/parent/dashboard").status_code == 200

    # Verify all 6 students have dedicated parent logins (parent1..parent6) isolated to their child
    for p_uname, expected_sid in (
        ("parent2", "STU105"),
        ("parent3", "STU102"),
        ("parent4", "STU103"),
        ("parent5", "STU104"),
        ("parent6", "STU106"),
    ):
        pc = flask_app.test_client()
        _login_as(pc, "parent", p_uname, "parent123")
        p_dash = pc.get("/parent/dashboard")
        assert p_dash.status_code == 200
        assert expected_sid.encode() in p_dash.data

    # Unlinked child STU103 remains forbidden for parent1
    assert client.get("/parent/dashboard?student_id=STU103").status_code == 403
    assert client.get(f"/students/{stu103['id']}").status_code == 403


def test_teacher_sees_and_modifies_only_assigned_students_and_subjects(app_ctx):
    flask_app, db = app_ctx
    client = flask_app.test_client()
    _login_as(client, "teacher", "teacher", "teacher123")

    stu101 = db.get_student_by_student_id("STU101")  # assigned to teacher
    stu104 = db.get_student_by_student_id("STU104")  # NOT assigned to teacher
    subjects = {s["subject_code"]: s for s in db.get_all_subjects()}
    assigned_sub = subjects["CS101"]    # subject_id 1 (assigned)
    unassigned_sub = subjects["AI101"]  # subject_id 5 (NOT assigned to teacher id=2)
    exams = db.get_all_exams()

    # Teacher list/dashboard includes STU101 and excludes unassigned STU104
    t_dash = client.get("/teacher/dashboard")
    assert t_dash.status_code == 200
    assert b"Aarav Sharma" in t_dash.data
    assert b"Sneha Iyer" not in t_dash.data

    t_students = client.get("/teacher/students")
    assert t_students.status_code == 200
    assert b"STU101" in t_students.data
    assert b"STU104" not in t_students.data

    assert client.get(f"/students/{stu101['id']}").status_code == 200
    assert client.get(f"/students/{stu104['id']}").status_code == 403
    assert client.get(f"/analytics?student_id={stu101['id']}&compare_id={stu104['id']}").status_code == 403

    csrf = _get_csrf(client, "/teacher/marks")

    # Cannot update mark on unassigned student
    resp_unassigned_stu = client.post(
        "/teacher/marks",
        data={
            "csrf_token": csrf,
            "student_record_id": str(stu104["id"]),
            "subject_id": str(assigned_sub["id"]),
            "exam_id": str(exams[0]["id"]),
            "marks_obtained": "95",
            "max_marks": "100",
        },
    )
    assert resp_unassigned_stu.status_code == 403

    # Cannot update mark on unassigned subject (AI101)
    resp_unassigned_sub = client.post(
        "/teacher/marks",
        data={
            "csrf_token": csrf,
            "student_record_id": str(stu101["id"]),
            "subject_id": str(unassigned_sub["id"]),
            "exam_id": str(exams[0]["id"]),
            "marks_obtained": "95",
            "max_marks": "100",
        },
    )
    assert resp_unassigned_sub.status_code == 403

    # Cannot update attendance or assignments on unassigned student / subject
    assert (
        client.post(
            "/teacher/attendance",
            data={
                "csrf_token": csrf,
                "student_record_id": str(stu104["id"]),
                "month_label": "Nov",
                "classes_attended": "18",
                "total_classes": "20",
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/teacher/assignments",
            data={
                "csrf_token": csrf,
                "student_record_id": str(stu101["id"]),
                "subject_id": str(unassigned_sub["id"]),
                "title": "Blocked Lab",
                "status": "Graded",
                "marks_obtained": "80",
                "max_marks": "100",
            },
        ).status_code
        == 403
    )


def test_admin_can_manage_records_and_relationship_validation(app_ctx):
    flask_app, db = app_ctx
    client = flask_app.test_client()
    _login_as(client, "admin", "admin", "admin123")

    stu104 = db.get_student_by_student_id("STU104")
    stu101 = db.get_student_by_student_id("STU101")
    parent1 = db.get_user_by_username("parent1")
    teacher = db.get_user_by_username("teacher")
    student_user = db.get_user_by_username("stu101")
    subjects = {s["subject_code"]: s for s in db.get_all_subjects()}
    exams = db.get_all_exams()

    # Admin can access any student and modify any subject
    assert client.get(f"/students/{stu104['id']}").status_code == 200
    csrf = _get_csrf(client, "/admin/marks")
    mark_resp = client.post(
        "/teacher/marks",
        data={
            "csrf_token": csrf,
            "student_record_id": str(stu104["id"]),
            "subject_id": str(subjects["AI101"]["id"]),
            "exam_id": str(exams[0]["id"]),
            "marks_obtained": "94",
            "max_marks": "100",
            "next": "admin_marks_page",
        },
        follow_redirects=False,
    )
    assert mark_resp.status_code == 302

    # Relationship validation at database layer (Fix 3)
    with pytest.raises(ValueError, match="role='parent'"):
        db.link_parent_student(teacher["id"], stu101["id"])
    with pytest.raises(ValueError, match="role='teacher'"):
        db.link_teacher_student(parent1["id"], stu101["id"])
    with pytest.raises(ValueError, match="role='teacher'"):
        db.link_teacher_subject(student_user["id"], subjects["CS101"]["id"])
    with pytest.raises(ValueError, match="does not exist"):
        db.link_parent_student(parent1["id"], 999999)
    with pytest.raises(ValueError, match="already linked"):
        db.link_parent_student(parent1["id"], stu101["id"])

    # Relationship validation via /users POST prevents bogus or duplicate links
    conn = db.get_db_connection()
    before_ps = conn.execute("SELECT COUNT(*) FROM parent_students").fetchone()[0]
    before_ts = conn.execute("SELECT COUNT(*) FROM teacher_students").fetchone()[0]
    conn.close()

    resp_bad_parent = client.post(
        "/users",
        data={
            "csrf_token": csrf,
            "action": "link_parent",
            "parent_user_id": str(teacher["id"]),
            "student_record_id": str(stu104["id"]),
        },
        follow_redirects=True,
    )
    assert resp_bad_parent.status_code == 200
    assert b"does not have the parent role" in resp_bad_parent.data

    resp_bad_teacher = client.post(
        "/users",
        data={
            "csrf_token": csrf,
            "action": "link_teacher",
            "teacher_user_id": str(parent1["id"]),
            "student_record_id": str(stu104["id"]),
        },
        follow_redirects=True,
    )
    assert resp_bad_teacher.status_code == 200
    assert b"does not have the teacher role" in resp_bad_teacher.data

    conn = db.get_db_connection()
    after_ps = conn.execute("SELECT COUNT(*) FROM parent_students").fetchone()[0]
    after_ts = conn.execute("SELECT COUNT(*) FROM teacher_students").fetchone()[0]
    conn.close()
    assert after_ps == before_ps
    assert after_ts == before_ts


def test_cross_portal_synchronization_marks_attendance_assignments(app_ctx):
    flask_app, db = app_ctx
    stu101 = db.get_student_by_student_id("STU101")
    subjects = {s["subject_code"]: s for s in db.get_all_subjects()}
    cs101 = subjects["CS101"]
    exams = db.get_all_exams()

    teacher_client = flask_app.test_client()
    _login_as(teacher_client, "teacher", "teacher", "teacher123")
    csrf = _get_csrf(teacher_client, "/teacher/marks")

    # 1. Teacher updates CS101 Unit Test 1 mark -> student & parent portals reflect same value
    resp_mark = teacher_client.post(
        "/teacher/marks",
        data={
            "csrf_token": csrf,
            "student_record_id": str(stu101["id"]),
            "subject_id": str(cs101["id"]),
            "exam_id": str(exams[0]["id"]),
            "marks_obtained": "99",
            "max_marks": "100",
        },
        follow_redirects=False,
    )
    assert resp_mark.status_code == 302
    refreshed_after_mark = db.get_student_by_id(stu101["id"])
    expected_exam_avg = refreshed_after_mark["previous_exam_marks"]

    # 2. Teacher updates attendance -> students.attendance_percentage syncs
    resp_att = teacher_client.post(
        "/teacher/attendance",
        data={
            "csrf_token": csrf,
            "student_record_id": str(stu101["id"]),
            "month_label": "Dec",
            "classes_attended": "19",
            "total_classes": "20",
        },
        follow_redirects=False,
    )
    assert resp_att.status_code == 302
    refreshed_after_att = db.get_student_by_id(stu101["id"])
    expected_att_pct = refreshed_after_att["attendance_percentage"]

    # 3. Teacher creates/grades assignment -> students.assignment_marks syncs
    resp_assign = teacher_client.post(
        "/teacher/assignments",
        data={
            "csrf_token": csrf,
            "student_record_id": str(stu101["id"]),
            "subject_id": str(cs101["id"]),
            "title": "Phase 6.1 Sync Assignment",
            "due_date": "2026-12-15",
            "status": "Graded",
            "marks_obtained": "96",
            "max_marks": "100",
        },
        follow_redirects=False,
    )
    assert resp_assign.status_code == 302
    refreshed_after_assign = db.get_student_by_id(stu101["id"])
    expected_assign_pct = refreshed_after_assign["assignment_marks"]

    # Verify Student portal sees identical synced values
    student_client = flask_app.test_client()
    _login_as(student_client, "student", "stu101", "student123")
    s_subjects_page = student_client.get("/student/subjects").data.decode("utf-8")
    s_progress_page = student_client.get("/student/progress").data.decode("utf-8")
    s_detail_page = student_client.get(f"/students/{stu101['id']}").data.decode("utf-8")
    s_att_page = student_client.get("/student/attendance").data.decode("utf-8")

    # CS101 average became (99 + 84 + 86) / 3 = 89.7% across subject analysis & student detail
    assert "89.7%" in s_subjects_page
    assert "99.0" in s_detail_page
    assert f"{expected_exam_avg}%" in s_progress_page
    assert str(expected_att_pct) in s_att_page
    assert "Phase 6.1 Sync Assignment" in s_att_page
    assert str(expected_assign_pct) in student_client.get("/student/dashboard").data.decode("utf-8")

    # Student submits a Pending assignment -> status syncs to Submitted
    pending_assign = teacher_client.post(
        "/teacher/assignments",
        data={
            "csrf_token": csrf,
            "student_record_id": str(stu101["id"]),
            "subject_id": str(cs101["id"]),
            "title": "Phase 6.1 Pending Submission Test",
            "due_date": "2026-12-20",
            "status": "Pending",
            "max_marks": "100",
        },
        follow_redirects=False,
    )
    assert pending_assign.status_code == 302
    pending_row = next(
        a
        for a in db.get_assignments_for_student(stu101["id"])
        if a["title"] == "Phase 6.1 Pending Submission Test"
    )
    stu_csrf = _get_csrf(student_client, "/student/attendance")
    sub_resp = student_client.post(
        f"/student/assignments/{pending_row['id']}/submit",
        data={"csrf_token": stu_csrf, "submission_notes": "Submitted work"},
        follow_redirects=False,
    )
    assert sub_resp.status_code == 302
    submitted_row = next(
        a
        for a in db.get_assignments_for_student(stu101["id"])
        if a["id"] == pending_row["id"]
    )
    assert submitted_row["status"] == "Submitted"

    # Verify Parent portal sees identical synced values
    parent_client = flask_app.test_client()
    _login_as(parent_client, "parent", "parent1", "parent123")
    p_marks_page = parent_client.get("/parent/marks?student_id=STU101").data.decode("utf-8")
    p_att_page = parent_client.get("/parent/attendance?student_id=STU101").data.decode("utf-8")
    assert "89.7%" in p_marks_page
    assert "99.0" in p_marks_page
    assert f"{expected_exam_avg}%" in p_marks_page
    assert str(expected_att_pct) in p_att_page
    assert f"{expected_assign_pct}%" in p_marks_page


def test_csrf_rejection_and_post_only_logout(app_ctx):
    flask_app, db = app_ctx
    stu101 = db.get_student_by_student_id("STU101")
    client = flask_app.test_client()
    _login_as(client, "teacher", "teacher", "teacher123")

    # POST without CSRF token is rejected with 403
    no_csrf = client.post(
        "/teacher/attendance",
        data={
            "student_record_id": str(stu101["id"]),
            "month_label": "Nov",
            "classes_attended": "15",
            "total_classes": "20",
        },
    )
    assert no_csrf.status_code == 403

    # API POST without CSRF token returns 403 JSON
    api_no_csrf = client.post("/api/chatbot", json={"question": "Summary?"})
    assert api_no_csrf.status_code == 403

    # GET /logout rejected (405 Method Not Allowed) and session preserved
    assert client.get("/logout").status_code == 405
    assert client.get("/teacher/dashboard").status_code == 200

    # POST /logout without CSRF rejected (403) and session preserved
    assert client.post("/logout", data={}).status_code == 403
    assert client.get("/teacher/dashboard").status_code == 200

    # Valid CSRF-protected POST /logout clears session completely
    csrf = _get_csrf(client, "/teacher/dashboard")
    logout_resp = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert logout_resp.status_code == 302
    assert "/login" in logout_resp.headers["Location"]

    with client.session_transaction() as sess:
        assert "logged_in" not in sess
        assert "user_id" not in sess

    assert client.get("/teacher/dashboard").status_code == 302


def test_security_headers_csp_and_conditional_hsts(app_ctx):
    flask_app, _db = app_ctx
    client = flask_app.test_client()

    # Over plain HTTP (SESSION_COOKIE_SECURE=False): CSP present, HSTS absent
    http_resp = client.get("/login")
    assert http_resp.status_code == 200
    csp = http_resp.headers.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self' https://cdn.jsdelivr.net" in csp
    assert "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net" in csp
    assert "Strict-Transport-Security" not in http_resp.headers
    assert http_resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert http_resp.headers.get("X-Frame-Options") == "SAMEORIGIN"

    # When HTTPS cookies enabled + HTTPS transport: HSTS must be present
    prev_secure = flask_app.config.get("SESSION_COOKIE_SECURE")
    try:
        flask_app.config["SESSION_COOKIE_SECURE"] = True
        plain_even_when_flag = client.get("/login")
        assert "Strict-Transport-Security" not in plain_even_when_flag.headers

        https_resp = client.get("/login", base_url="https://localhost")
        assert "max-age=31536000" in https_resp.headers.get("Strict-Transport-Security", "")
    finally:
        flask_app.config["SESSION_COOKIE_SECURE"] = prev_secure


def test_db_path_identical_across_launch_directories():
    """Launching from /tmp or / must resolve the exact same centralized DB path without creating extras."""
    probe = (
        "import json, os, sys; "
        f"sys.path.insert(0, {str(PROJECT_ROOT)!r}); "
        "import config, database, app; "
        "from models import predict; "
        "print(json.dumps({"
        "'config': config.BaseConfig.DB_PATH, "
        "'database': database.DB_PATH, "
        "'app': app.app.config['DB_PATH'], "
        "'predict': predict.DB_PATH"
        "}))"
    )
    with tempfile.TemporaryDirectory() as fake_cwd:
        for rel_setting in ("", "student_performance.db"):
            env = dict(os.environ)
            env["EDUPREDICT_ENV"] = "testing"
            if rel_setting:
                env["EDUPREDICT_DB_PATH"] = rel_setting
            else:
                env.pop("EDUPREDICT_DB_PATH", None)

            proc_tmp = subprocess.run(
                [sys.executable, "-c", probe],
                cwd=fake_cwd,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            proc_root = subprocess.run(
                [sys.executable, "-c", probe],
                cwd=str(PROJECT_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            import json

            d_tmp = json.loads(proc_tmp.stdout.strip().splitlines()[-1])
            d_root = json.loads(proc_root.stdout.strip().splitlines()[-1])
            assert d_tmp == d_root
            assert len(set(d_tmp.values())) == 1
            assert Path(d_tmp["database"]).resolve() == PROD_DB_PATH
            assert not (Path(fake_cwd) / "student_performance.db").exists()


def test_wsgi_blocks_wsgiref_fallback_in_production(isolated_env, monkeypatch):
    import wsgi

    orig_import = builtins.__import__

    def _block_wsgi_servers(name, *args, **kwargs):
        if name in ("waitress", "gunicorn") or name.startswith("gunicorn."):
            raise ImportError(f"blocked {name}")
        return orig_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _block_wsgi_servers)
    monkeypatch.setitem(wsgi.application.config, "ENV_NAME", "production")

    with pytest.raises(RuntimeError, match="wsgiref fallback is disabled in production"):
        wsgi.serve()


def test_production_db_untouched():
    """Confirm production SQLite DB passes integrity check and contains intact seed count."""
    import sqlite3

    conn = sqlite3.connect(f"file:{PROD_DB_PATH}?mode=ro", uri=True)
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        count = conn.execute("SELECT COUNT(*) FROM students").fetchone()[0]
        assert str(integrity).lower() == "ok"
        assert count >= 6
    finally:
        conn.close()


def test_chatbot_dynamic_ai_responses_all_roles(app_ctx):
    """Verify chatbot accurately calculates dynamic, typo-tolerant responses across Student/Parent/Teacher/Admin."""
    flask_app, _db = app_ctx

    # 1. Student (STU102): exact typo query from bug report must calculate attendance projection, NOT weak subject
    stu_client = flask_app.test_client()
    _login_as(stu_client, "student", "stu102", "student123")
    csrf = _get_csrf(stu_client, "/student/chatbot")

    att_resp = stu_client.post(
        "/api/chatbot",
        json={"question": "what will be my attendence if i all next weak class"},
        headers={"X-CSRFToken": csrf},
    )
    assert att_resp.status_code == 200
    att_reply = att_resp.get_json()["reply"]
    assert "Attendance Projection" in att_reply
    assert "75/85" in att_reply
    assert "88.24%" in att_reply
    assert "Discrete Mathematics" not in att_reply

    # Miss classes calculation + subject-specific lookup + assignments query
    miss_resp = stu_client.post(
        "/api/chatbot",
        json={"question": "what if I miss 3 classes?"},
        headers={"X-CSRFToken": csrf},
    )
    assert miss_resp.status_code == 200
    assert "70/83" in miss_resp.get_json()["reply"]

    subj_resp = stu_client.post(
        "/api/chatbot",
        json={"question": "How am I doing in math and what assignments are pending?"},
        headers={"X-CSRFToken": csrf},
    )
    assert subj_resp.status_code == 200
    subj_reply = subj_resp.get_json()["reply"]
    assert "Discrete Mathematics" in subj_reply
    assert "Pending" in subj_reply or "pending" in subj_reply

    # Follow-up turn resolution with previous history
    follow_resp = stu_client.post(
        "/api/chatbot",
        json={"question": "what if I miss 2 more?"},
        headers={"X-CSRFToken": csrf},
    )
    assert follow_resp.status_code == 200
    assert "%" in follow_resp.get_json()["reply"]

    # 2. Parent (parent3 linked to STU102): receives grounded answer for STU102, blocked for STU101
    parent_client = flask_app.test_client()
    _login_as(parent_client, "parent", "parent3", "parent123")
    p_csrf = _get_csrf(parent_client, "/chatbot")
    p_ok = parent_client.post(
        "/api/chatbot",
        json={"question": "what is my child's attendence if attending next week?"},
        headers={"X-CSRFToken": p_csrf},
    )
    assert p_ok.status_code == 200
    assert "Priya Patel" in p_ok.get_json()["reply"]
    assert "88.24%" in p_ok.get_json()["reply"]

    p_denied = parent_client.post(
        "/api/chatbot",
        json={"question": "Tell me about STU101"},
        headers={"X-CSRFToken": p_csrf},
    )
    assert p_denied.status_code == 200
    assert "Access restricted" in p_denied.get_json()["reply"]

    # 3. Teacher & Admin: class summary + named authorized student lookup
    teacher_client = flask_app.test_client()
    _login_as(teacher_client, "teacher", "teacher", "teacher123")
    t_csrf = _get_csrf(teacher_client, "/chatbot")
    t_named = teacher_client.post(
        "/api/chatbot",
        json={"question": "how is Priya Patel's attendence and marks?", "student_id": "class_summary"},
        headers={"X-CSRFToken": t_csrf},
    )
    assert t_named.status_code == 200
    assert "Priya Patel" in t_named.get_json()["reply"]

    admin_client = flask_app.test_client()
    _login_as(admin_client, "admin", "admin", "admin123")
    a_csrf = _get_csrf(admin_client, "/chatbot")
    a_top = admin_client.post(
        "/api/chatbot",
        json={"question": "who is the top student and who has attendance shortage?", "student_id": "class_summary"},
        headers={"X-CSRFToken": a_csrf},
    )
    assert a_top.status_code == 200
    assert "Top performer" in a_top.get_json()["reply"]
    assert "Below 75% threshold" in a_top.get_json()["reply"]

    # 4. GPA query calculates 4.0 and 10.0 scales cleanly even offline
    gpa_resp = stu_client.post(
        "/api/chatbot",
        json={"question": "calculate gpa too"},
        headers={"X-CSRFToken": csrf},
    )
    assert gpa_resp.status_code == 200
    assert "/4.0" in gpa_resp.get_json()["reply"]
    assert "/10.0" in gpa_resp.get_json()["reply"]


def test_gemini_api_integration_and_privacy_isolation(app_ctx, monkeypatch):
    """Verify Gemini API multi-turn integration, model fallback, and strict privacy guardrails."""
    import io
    import json
    import urllib.error
    import urllib.request

    flask_app, _db = app_ctx
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key-12345")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.0-flash")

    captured_calls = []

    class _FakeResp:
        def __init__(self, payload_dict):
            self._raw = json.dumps(payload_dict).encode("utf-8")

        def read(self):
            return self._raw

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _fake_urlopen(req, timeout=15):
        url = req.full_url
        body = json.loads(req.data.decode("utf-8"))
        captured_calls.append({"url": url, "body": body})
        # Simulate primary model 404 fallback to next Gemini Flash model
        if "gemini-2.0-flash:generateContent" in url:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b"{}"))
        return _FakeResp(
            {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": (
                                        "Hi Rohan! Based on your current marks (63.6% exam avg), your estimated "
                                        "GPA is 1.0/4.0. Focusing on Discrete Mathematics first will boost it quickly."
                                    )
                                }
                            ]
                        }
                    }
                ]
            }
        )

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    stu_client = flask_app.test_client()
    _login_as(stu_client, "student", "stu103", "student123")
    csrf = _get_csrf(stu_client, "/student/chatbot")

    # UI badge shows Gemini active
    chat_html = stu_client.get("/student/chatbot").data.decode("utf-8")
    assert "Gemini AI + SQLite Grounded" in chat_html

    # Unauthorized mention must be blocked BEFORE calling Gemini API
    blocked = stu_client.post(
        "/api/chatbot",
        json={"question": "Show me STU101 marks"},
        headers={"X-CSRFToken": csrf},
    )
    assert blocked.status_code == 200
    assert "Access restricted" in blocked.get_json()["reply"]
    assert len(captured_calls) == 0

    # Authorized conversational question calls Gemini with grounded snapshot & fallback model
    resp = stu_client.post(
        "/api/chatbot",
        json={"question": "calculate my gpa and give friendly study advice"},
        headers={"X-CSRFToken": csrf},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["source"] == "gemini-grounded"
    assert "Hi Rohan!" in data["reply"]
    assert len(captured_calls) == 2
    assert "gemini-flash-lite-latest:generateContent" in captured_calls[1]["url"]
    assert "systemInstruction" in captured_calls[1]["body"]
    assert "STU103" in json.dumps(captured_calls[1]["body"])


def test_ml_model_recovers_from_sklearn_version_mismatch(monkeypatch):
    """Verify load_model recovers seamlessly from cross-version joblib unpickling errors."""
    from models import predict

    predict.reload_model()

    def _broken_joblib_load(_path):
        raise AttributeError("Simulated scikit-learn 1.8 unpickling incompatibility")

    monkeypatch.setattr(predict.joblib, "load", _broken_joblib_load)
    try:
        model = predict.load_model()
        assert model is not None
        score = predict.predict_final_marks(
            previous_exam_marks=84.0,
            attendance_percentage=92.0,
            assignment_marks=88.0,
            study_hours_per_week=14.0,
            course_domain="Mathematics",
        )
        assert 0.0 <= score <= 100.0
    finally:
        predict.reload_model()


def test_clean_package_archive_excludes_secrets_and_venv(tmp_path):
    """Verify clean export ZIP excludes .env, .venv, .git, runtime DBs, and dead clutter."""
    import sqlite3
    import zipfile
    import package_source

    clean_zip = tmp_path / "clean_source.zip"
    package_source.create_clean_archive(output_path=str(clean_zip))
    with zipfile.ZipFile(clean_zip, "r") as zf:
        names = set(zf.namelist())

    assert "app.py" in names
    assert ".env.example" in names
    assert ".env" not in names
    assert "package-lock.json" not in names
    assert "app.py.txt" not in names
    assert "student_performance.db" not in names
    assert not any(n.startswith(".venv/") or n.startswith(".git/") or n.endswith(".db") for n in names)

    sanitized_zip = tmp_path / "clean_sanitized.zip"
    package_source.create_clean_archive(output_path=str(sanitized_zip), include_sanitized_db=True)
    with zipfile.ZipFile(sanitized_zip, "r") as zf:
        assert "student_performance.db" in zf.namelist()
        extracted = tmp_path / "extracted.db"
        extracted.write_bytes(zf.read("student_performance.db"))

    conn = sqlite3.connect(str(extracted))
    try:
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        assert len(tables) == 16
        assert conn.execute("SELECT COUNT(*) FROM chatbot_conversations").fetchone()[0] == 0
    finally:
        conn.close()


def test_attendance_calculator_fraction_breakdown_and_error_handling(app_ctx):
    """Verify cumulative attendance math breakdown (0/1 -> 3/4 = 75%) and 0/0 validation."""
    from attendance_calculator import validate_and_calculate_attendance

    res, err = validate_and_calculate_attendance(1, 0, 75.0)
    assert err is None
    assert res["classes_needed"] == 3
    assert res["needed_after_attended"] == 3
    assert res["needed_after_total"] == 4
    assert res["needed_after_percentage"] == 75.0
    assert "3/4 (75.0%)" in res["required_message"]

    bad_res, bad_err = validate_and_calculate_attendance(0, 0, 75.0)
    assert bad_res is None
    assert "greater than zero" in bad_err


def test_csrf_token_refresh_endpoint_and_session_expiry(app_ctx):
    """Verify /api/csrf-token serves active session CSRF tokens and detects expired sessions."""
    flask_app, _db = app_ctx
    client = flask_app.test_client()

    # Unauthenticated call gets 401 auth_required; stale POST gets 403 auth_required=True
    unauth = client.get("/api/csrf-token")
    assert unauth.status_code == 401
    assert unauth.get_json()["auth_required"] is True

    stale_post = client.post("/api/chatbot", json={"question": "Which subject should I improve?"})
    assert stale_post.status_code == 403
    assert stale_post.get_json()["auth_required"] is True

    # After login, /api/csrf-token returns the live session token so stale tabs can recover
    _login_as(client, "student", "stu101", "student123")
    tok_resp = client.get("/api/csrf-token")
    assert tok_resp.status_code == 200
    tok = tok_resp.get_json()["csrf_token"]

    chat_resp = client.post(
        "/api/chatbot",
        json={"question": "Which subject should I improve?"},
        headers={"X-CSRFToken": tok},
    )
    assert chat_resp.status_code == 200
    assert chat_resp.get_json()["ok"] is True
