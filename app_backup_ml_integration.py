from functools import wraps
import hmac
import os
import secrets
import sqlite3
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

from analytics import (
    compute_attendance_performance_correlation,
    evaluate_early_warnings,
    generate_study_recommendations,
    get_risk_badge_class,
)
from chatbot import answer_academic_question, resolve_permitted_students
from database import (
    add_course,
    add_or_update_assignment,
    add_student,
    add_subject,
    clear_chatbot_history_for_user,
    create_user,
    get_all_courses,
    get_all_exams,
    get_all_students,
    get_all_subjects,
    get_all_users,
    get_assignments_for_student,
    get_assignments_for_teacher,
    get_chatbot_history_for_user,
    get_class_exam_averages,
    get_class_subject_averages,
    get_dashboard_stats,
    get_latest_predictions_map,
    get_overall_attendance_trend,
    get_parent_links_map,
    get_prediction_by_id,
    get_predictions_for_student,
    get_recent_predictions,
    get_student_attendance,
    get_student_attendance_trend,
    get_student_by_email,
    get_student_by_id,
    get_student_by_student_id,
    get_student_exam_history,
    get_student_subject_marks,
    get_student_subject_summary,
    get_students_for_parent,
    get_students_for_teacher,
    get_subjects_for_teacher,
    get_teacher_links_map,
    get_teacher_subject_links_map,
    get_user_by_email,
    get_user_by_id,
    get_user_by_username,
    init_db,
    is_teacher_assigned_subject,
    link_parent_student,
    link_teacher_student,
    link_teacher_subject,
    save_chatbot_turn,
    save_prediction,
    set_student_active,
    set_user_active,
    submit_student_assignment,
    update_student,
    update_user_password,
    upsert_attendance_record,
    upsert_subject_mark,
)
from attendance_calculator import validate_and_calculate_attendance
from models.predict import load_metadata, predict_student_details
from simulator import (
    extract_student_baseline,
    run_simulation,
    solve_target_assessment_marks,
    validate_simulator_inputs,
)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-key-change-in-production")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Ensure database tables, safe migrations, and initial records exist on startup
init_db()


def classify_performance_status(predicted_marks):
    """
    Classify predicted final exam marks using clear academic thresholds:
    - >= 75.0 : On Track
    - 60.0 to 74.99 : Developing
    - < 60.0 : Needs Support
    """
    if predicted_marks >= 75.0:
        return "On Track"
    if predicted_marks >= 60.0:
        return "Developing"
    return "Needs Support"


def get_status_badge_class(status):
    """Return Bootstrap badge classes for a performance status label."""
    if status == "On Track":
        return "bg-success-subtle text-success"
    if status == "Developing":
        return "bg-warning-subtle text-warning-emphasis"
    return "bg-danger-subtle text-danger"


app.jinja_env.globals["get_status_badge_class"] = get_status_badge_class
app.jinja_env.globals["get_risk_badge_class"] = get_risk_badge_class


def get_csrf_token():
    """Return or generate a per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = get_csrf_token


@app.before_request
def validate_csrf_on_post():
    """Enforce CSRF token validation on all state-changing POST requests."""
    if request.method != "POST" or not app.config.get("CSRF_ENABLED", True):
        return None
    expected = session.get("_csrf_token", "")
    submitted = request.form.get("csrf_token") or request.headers.get("X-CSRFToken", "")
    if not expected or not submitted or not hmac.compare_digest(expected, str(submitted)):
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"ok": False, "error": "Invalid or missing CSRF token."}), 403
        abort(403)
    return None


def _dashboard_url_for_role(role):
    """Return the dedicated dashboard URL for a user's role."""
    if role == "admin":
        return url_for("admin_dashboard")
    if role == "student":
        return url_for("student_dashboard")
    if role == "teacher":
        return url_for("teacher_dashboard")
    if role == "parent":
        return url_for("parent_dashboard")
    return url_for("login")


def login_required(view_func):
    """Redirect unauthenticated users and sync session role/record from SQLite."""

    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if not session.get("logged_in") or not session.get("user_id"):
            session.clear()
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login"))

        user = get_user_by_id(session.get("user_id"))
        if user is None or not user["is_active"]:
            session.clear()
            flash("Your session is no longer active. Please log in again.", "warning")
            return redirect(url_for("login"))

        if user["role"] == "student" and user["student_record_id"] is not None:
            stu = get_student_by_id(user["student_record_id"])
            if stu is not None and not stu["is_active"]:
                session.clear()
                flash("Your student profile is deactivated. Contact an administrator.", "warning")
                return redirect(url_for("student_login"))

        # Always keep role and linked student synced with the database user row
        session["username"] = user["username"]
        session["role"] = user["role"]
        session["student_record_id"] = user["student_record_id"]
        return view_func(*args, **kwargs)

    return wrapped_view


def roles_required(*allowed_roles):
    """Restrict route access to users whose session role is in allowed_roles."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapped_view(*args, **kwargs):
            if session.get("role") not in allowed_roles:
                abort(403)
            return view_func(*args, **kwargs)

        return wrapped_view

    return decorator


def can_access_student(record_id):
    """Enforce server-side record ownership for Admin, Teacher, Student, and Parent roles."""
    role = session.get("role")
    if role == "admin":
        return True
    if role == "teacher":
        authorized = get_students_for_teacher(session.get("user_id"))
        return record_id in {row["id"] for row in authorized}
    if role == "student":
        return session.get("student_record_id") == record_id
    if role == "parent":
        linked = get_students_for_parent(session.get("user_id"))
        return record_id in {row["id"] for row in linked}
    return False


def parse_and_validate_student_form(form):
    """Validate and parse student form inputs, returning (data_dict, error_message)."""
    student_id = form.get("student_id", "").strip().upper()
    student_name = form.get("student_name", "").strip()
    course = form.get("course", "").strip()
    year_level = form.get("year_level", "").strip()
    class_name = form.get("class_name", "").strip()
    if not class_name and course:
        class_name = f"{course} - {year_level}".strip(" -")
    email = form.get("email", "").strip().lower()
    section = form.get("section", "A").strip() or "A"
    roll_number = form.get("roll_number", "").strip() or student_id
    phone = form.get("phone", "").strip()

    if not student_id or not student_name or not class_name:
        return None, "Student ID, Student Name, and Class/Course are required."
    if email and "@" not in email:
        return None, "Please enter a valid email address."

    try:
        attendance_percentage = float(form.get("attendance_percentage", ""))
        previous_exam_marks = float(form.get("previous_exam_marks", ""))
        assignment_marks = float(form.get("assignment_marks", ""))
        study_hours_per_week = float(form.get("study_hours_per_week", ""))
    except ValueError:
        return None, "Please enter valid numeric values for marks, attendance, and study hours."

    raw_actual = form.get("actual_final_marks", "").strip()
    actual_final_marks = None
    if raw_actual:
        try:
            actual_final_marks = float(raw_actual)
        except ValueError:
            return None, "Actual final marks must be a valid number."
        if not (0 <= actual_final_marks <= 100):
            return None, "Actual final marks must be between 0 and 100."

    if not (0 <= attendance_percentage <= 100):
        return None, "Attendance percentage must be between 0 and 100."

    if not (0 <= previous_exam_marks <= 100) or not (0 <= assignment_marks <= 100):
        return None, "Exam and assignment marks must be between 0 and 100."

    if not (0 <= study_hours_per_week <= 168):
        return None, "Study hours per week must be between 0 and 168."

    return (
        {
            "student_id": student_id,
            "student_name": student_name,
            "class_name": class_name,
            "attendance_percentage": attendance_percentage,
            "previous_exam_marks": previous_exam_marks,
            "assignment_marks": assignment_marks,
            "study_hours_per_week": study_hours_per_week,
            "actual_final_marks": actual_final_marks,
            "email": email or None,
            "course": course,
            "year_level": year_level,
            "section": section,
            "roll_number": roll_number,
            "phone": phone,
        },
        None,
    )


def _build_student_analytics_bundle(student, latest_pred=None):
    """Build warnings, recommendations, exam history, and subject summary for a student."""
    sid = student["id"]
    exam_history = get_student_exam_history(sid)
    subject_summary = get_student_subject_summary(sid)
    warning_info = evaluate_early_warnings(
        student,
        latest_prediction=latest_pred,
        exam_history=exam_history,
        subject_summary=subject_summary,
    )
    recommendations_info = generate_study_recommendations(
        student,
        latest_prediction=latest_pred,
        subject_summary=subject_summary,
        exam_history=exam_history,
    )
    return {
        "warning": warning_info,
        "recommendations": recommendations_info,
        "exam_history": exam_history,
        "subject_summary": subject_summary,
    }


@app.errorhandler(403)
def forbidden_error(_error):
    """Render a clear 403 Forbidden page when role or record ownership fails."""
    return render_template("error_403.html", page_title="Access Denied"), 403


@app.route("/")
def index():
    """Redirect root URL to the role's dedicated dashboard if logged in, else /login."""
    if session.get("logged_in") and session.get("role"):
        return redirect(_dashboard_url_for_role(session.get("role")))
    return redirect(url_for("login"))


def _handle_role_login(expected_role=None, template_name="role_login.html", role_meta=None):
    """Shared server-side authentication handler enforcing role matching and session rotation."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        user = get_user_by_username(username)
        if user and check_password_hash(user["password_hash"], password):
            if not user["is_active"]:
                flash("Your account has been deactivated. Contact an administrator.", "danger")
                return render_template(
                    template_name,
                    page_title=role_meta["title"] if role_meta else "Login",
                    role_meta=role_meta,
                    current_username=None,
                    current_role=None,
                ), 403

            if user["role"] == "student" and user["student_record_id"] is not None:
                linked_stu = get_student_by_id(user["student_record_id"])
                if linked_stu is not None and not linked_stu["is_active"]:
                    flash("Your student record is currently inactive. Contact an administrator.", "danger")
                    return render_template(
                        template_name,
                        page_title=role_meta["title"] if role_meta else "Login",
                        role_meta=role_meta,
                        current_username=None,
                        current_role=None,
                    ), 403

            if expected_role and user["role"] != expected_role:
                flash(
                    f"Access denied: '{user['username']}' is a {user['role'].capitalize()} account "
                    f"and cannot sign in through the {expected_role.capitalize()} Login page.",
                    "danger",
                )
                return render_template(
                    template_name,
                    page_title=role_meta["title"] if role_meta else "Login",
                    role_meta=role_meta,
                    current_username=session.get("username") if session.get("logged_in") else None,
                    current_role=session.get("role") if session.get("logged_in") else None,
                ), 403

            session.clear()
            session["logged_in"] = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["student_record_id"] = user["student_record_id"]
            session["_csrf_token"] = secrets.token_hex(32)
            flash(f"Welcome back, {user['full_name'] or user['username']} ({user['role'].capitalize()})!", "success")
            return redirect(_dashboard_url_for_role(user["role"]))

        flash("Invalid username or password. Please try again.", "danger")

    return render_template(
        template_name,
        page_title=role_meta["title"] if role_meta else "Login",
        role_meta=role_meta,
        current_username=session.get("username") if session.get("logged_in") else None,
        current_role=session.get("role") if session.get("logged_in") else None,
    )


ROLE_LOGIN_META = {
    "admin": {
        "role": "admin",
        "title": "Admin Login",
        "subtitle": "System administration, user management, and school-wide analytics",
        "icon": "bi-shield-lock-fill",
        "badge_class": "bg-primary",
        "form_action": "admin_login",
    },
    "student": {
        "role": "student",
        "title": "Student Login",
        "subtitle": "View your marks, AI predictions, What-If Simulator, and study plan",
        "icon": "bi-mortarboard-fill",
        "badge_class": "bg-info text-dark",
        "form_action": "student_login",
    },
    "teacher": {
        "role": "teacher",
        "title": "Teacher Login",
        "subtitle": "Manage assigned students, subjects, marks, attendance, and assignments",
        "icon": "bi-easel2-fill",
        "badge_class": "bg-success",
        "form_action": "teacher_login",
    },
    "parent": {
        "role": "parent",
        "title": "Parent Login",
        "subtitle": "Monitor your linked child's marks, attendance, and study guidance",
        "icon": "bi-people-fill",
        "badge_class": "bg-warning text-dark",
        "form_action": "parent_login",
    },
}


@app.route("/login", methods=["GET", "POST"])
def login():
    """Common login portal allowing role selection (and legacy POST fallback)."""
    if request.method == "POST":
        return _handle_role_login(expected_role=None, template_name="login.html")

    return render_template(
        "login.html",
        page_title="Select Login Portal",
        current_username=session.get("username") if session.get("logged_in") else None,
        current_role=session.get("role") if session.get("logged_in") else None,
    )


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    """Dedicated Administrator login page."""
    return _handle_role_login(expected_role="admin", role_meta=ROLE_LOGIN_META["admin"])


@app.route("/student/login", methods=["GET", "POST"])
def student_login():
    """Dedicated Student login page."""
    return _handle_role_login(expected_role="student", role_meta=ROLE_LOGIN_META["student"])


@app.route("/teacher/login", methods=["GET", "POST"])
def teacher_login():
    """Dedicated Teacher login page."""
    return _handle_role_login(expected_role="teacher", role_meta=ROLE_LOGIN_META["teacher"])


@app.route("/parent/login", methods=["GET", "POST"])
def parent_login():
    """Dedicated Parent login page."""
    return _handle_role_login(expected_role="parent", role_meta=ROLE_LOGIN_META["parent"])


@app.route("/logout")
def logout():
    """Log out the current user and clear session data."""
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password_route():
    """Allow any authenticated user to securely update their own password."""
    user = get_user_by_id(session.get("user_id"))
    if request.method == "POST":
        current_pw = request.form.get("current_password", "")
        new_pw = request.form.get("new_password", "")
        confirm_pw = request.form.get("confirm_password", "")

        if not check_password_hash(user["password_hash"], current_pw):
            flash("Current password is incorrect.", "danger")
            return render_template("change_password.html", page_title="Change Password", user=user)
        if len(new_pw) < 6:
            flash("New password must be at least 6 characters long.", "danger")
            return render_template("change_password.html", page_title="Change Password", user=user)
        if new_pw != confirm_pw:
            flash("New password and confirmation do not match.", "danger")
            return render_template("change_password.html", page_title="Change Password", user=user)

        update_user_password(user["id"], new_pw)
        flash("Your password has been updated securely.", "success")
        return redirect(_dashboard_url_for_role(session.get("role")))

    return render_template("change_password.html", page_title="Change Password", user=user)


@app.route("/dashboard")
@login_required
def dashboard():
    """Redirect to the authenticated user's dedicated role dashboard."""
    return redirect(_dashboard_url_for_role(session.get("role")))


_SAFE_MANAGE_REDIRECTS = {
    "teacher_dashboard",
    "teacher_marks_page",
    "teacher_attendance_page",
    "teacher_assignments_page",
    "admin_teachers_page",
    "admin_parents_page",
    "admin_marks_page",
    "admin_attendance_page",
    "users_management",
}


def _redirect_after_manage_post(default_endpoint=None):
    """Redirect POST handlers safely back to an allowlisted source endpoint or role dashboard."""
    candidate = request.form.get("next", "").strip()
    if candidate in _SAFE_MANAGE_REDIRECTS:
        return redirect(url_for(candidate))
    if default_endpoint:
        return redirect(url_for(default_endpoint))
    return redirect(_dashboard_url_for_role(session.get("role")))


def _compute_live_prediction(student):
    """Compute a live ML prediction payload without saving a duplicate DB row."""
    required_fields = (
        "previous_exam_marks",
        "attendance_percentage",
        "assignment_marks",
        "study_hours_per_week",
    )
    missing = [f for f in required_fields if student[f] is None or student[f] == ""]
    if missing:
        return {
            "available": False,
            "score": None,
            "model_name": "Insufficient Data",
            "prediction_label": "Prediction Unavailable",
            "reason": f"Missing required academic metrics: {', '.join(missing)}.",
        }
    try:
        res = predict_student_details(
            {
                "previous_exam_marks": student["previous_exam_marks"],
                "attendance_percentage": student["attendance_percentage"],
                "assignment_marks": student["assignment_marks"],
                "study_hours_per_week": student["study_hours_per_week"],
                "course": student["course"] if "course" in student.keys() else "",
                "class_name": student["class_name"],
            }
        )
        score = float(res["predicted_final_marks"])
        model_name = res.get("selected_model", "Trained Model")
        return {
            "available": True,
            "score": score,
            "model_name": model_name,
            "prediction_label": f"Trained {model_name} (UCI Student Performance)",
            "reason": None,
        }
    except Exception as exc:
        return {
            "available": False,
            "score": None,
            "model_name": "Model Unavailable",
            "prediction_label": "Prediction Unavailable",
            "reason": str(exc),
        }


def _build_cohort_dashboard_context(students, exam_rows=None):
    """Build shared KPIs, early warnings, and summary charts for Admin and Teacher views."""
    latest_predictions = get_latest_predictions_map()
    if students:
        n = len(students)
        stats = {
            "total_students": n,
            "avg_exam_marks": round(sum(float(s["previous_exam_marks"]) for s in students) / n, 1),
            "avg_assignment_marks": round(sum(float(s["assignment_marks"]) for s in students) / n, 1),
            "avg_attendance": round(sum(float(s["attendance_percentage"]) for s in students) / n, 1),
            "avg_study_hours": round(sum(float(s["study_hours_per_week"]) for s in students) / n, 1),
        }
    else:
        stats = {
            "total_students": 0,
            "avg_exam_marks": 0,
            "avg_assignment_marks": 0,
            "avg_attendance": 0,
            "avg_study_hours": 0,
        }

    student_analytics = {}
    early_warning_students = []
    at_risk_count = 0

    for s in students:
        pred = latest_predictions.get(s["id"])
        bundle = _build_student_analytics_bundle(s, pred)
        student_analytics[s["id"]] = bundle
        if bundle["warning"]["risk_level"] != "On Track":
            at_risk_count += 1
            early_warning_students.append(
                {
                    "student": s,
                    "prediction": pred,
                    "warning": bundle["warning"],
                    "recommendations": bundle["recommendations"],
                }
            )

    early_warning_students.sort(
        key=lambda item: 0 if item["warning"]["risk_level"] == "High Risk" else 1
    )

    chart_students = list(reversed(students[:10]))
    chart_data = {
        "labels": [s["student_name"] for s in chart_students],
        "exam_marks": [s["previous_exam_marks"] for s in chart_students],
        "assignment_marks": [s["assignment_marks"] for s in chart_students],
        "attendance": [s["attendance_percentage"] for s in chart_students],
    }

    if exam_rows is not None:
        exam_trend_data = {
            "labels": [e["exam_name"] for e in exam_rows],
            "values": [e["class_avg"] for e in exam_rows],
        }
    else:
        exam_buckets = {}
        for s in students:
            for ex_row in student_analytics[s["id"]]["exam_history"]:
                key = (ex_row["exam_order"], ex_row["exam_name"])
                exam_buckets.setdefault(key, []).append(float(ex_row["avg_percentage"]))
        sorted_exams = sorted(exam_buckets.keys())
        exam_trend_data = {
            "labels": [k[1] for k in sorted_exams],
            "values": [round(sum(exam_buckets[k]) / len(exam_buckets[k]), 1) for k in sorted_exams],
        }

    return {
        "stats": stats,
        "latest_predictions": latest_predictions,
        "student_analytics": student_analytics,
        "early_warning_students": early_warning_students,
        "at_risk_count": at_risk_count,
        "chart_data": chart_data,
        "exam_trend_data": exam_trend_data,
    }


def _build_student_portal_context(student):
    """Build complete analytics, charts, predictions, and recommendation context for one student."""
    predictions = get_predictions_for_student(student["id"])
    latest_pred = predictions[0] if predictions else None
    bundle = _build_student_analytics_bundle(student, latest_pred)
    attendance_trend = get_student_attendance_trend(student["id"])
    assignments = get_assignments_for_student(student["id"])
    pending_count = sum(1 for a in assignments if a["status"] == "Pending")
    upcoming_exams = get_all_exams()

    class_subject_avgs = get_class_subject_averages(student["class_name"])
    class_exam_avgs = get_class_exam_averages(student["class_name"])
    class_subj_map = {r["subject_code"]: r["class_avg"] for r in class_subject_avgs}
    class_exam_map = {r["exam_name"]: r["class_avg"] for r in class_exam_avgs}

    ordered_subjects = list(reversed(bundle["subject_summary"]))
    subject_chart_data = {
        "labels": [r["subject_name"] for r in ordered_subjects],
        "student_scores": [r["avg_percentage"] for r in ordered_subjects],
        "class_averages": [class_subj_map.get(r["subject_code"], 0) for r in ordered_subjects],
    }
    exam_history = bundle["exam_history"]
    exam_chart_data = {
        "labels": [e["exam_name"] for e in exam_history],
        "student_scores": [e["avg_percentage"] for e in exam_history],
        "class_averages": [class_exam_map.get(e["exam_name"], 0) for e in exam_history],
    }
    attendance_trend_data = {
        "labels": [r["month_label"] for r in attendance_trend],
        "values": [r["attendance_percentage"] for r in attendance_trend],
    }

    exam_delta = (
        round(float(exam_history[-1]["avg_percentage"]) - float(exam_history[0]["avg_percentage"]), 1)
        if len(exam_history) >= 2
        else 0.0
    )
    weak_subjects = [s for s in reversed(bundle["subject_summary"]) if float(s["avg_percentage"]) < 75.0]
    daily_study_hours = round(float(student["study_hours_per_week"] or 0.0) / 7.0, 2)
    live_prediction = _compute_live_prediction(student)
    live_status = (
        classify_performance_status(live_prediction["score"])
        if live_prediction["available"]
        else "Insufficient Data"
    )

    current_weekly = float(student["study_hours_per_week"] or 0.0)
    recommended_weekly_hours = round(max(current_weekly, 14.0 if weak_subjects else 12.0), 1)
    recommended_daily_hours = round(recommended_weekly_hours / 7.0, 2)

    if predictions:
        chart_rows = list(reversed(predictions[:8]))
        comparison_chart_data = {
            "labels": [row["predicted_at"][:10] for row in chart_rows],
            "previous_marks": [row["previous_exam_marks"] for row in chart_rows],
            "predicted_marks": [row["predicted_final_marks"] for row in chart_rows],
            "actual_marks": [student["actual_final_marks"] for _ in chart_rows],
        }
    elif live_prediction["available"]:
        comparison_chart_data = {
            "labels": [student["student_name"]],
            "previous_marks": [student["previous_exam_marks"]],
            "predicted_marks": [live_prediction["score"]],
            "actual_marks": [student["actual_final_marks"]],
        }
    else:
        comparison_chart_data = {"labels": [], "previous_marks": [], "predicted_marks": [], "actual_marks": []}

    return {
        "student": student,
        "latest_prediction": latest_pred,
        "predictions": predictions,
        "warning_info": bundle["warning"],
        "recommendations_info": bundle["recommendations"],
        "subject_summary": bundle["subject_summary"],
        "weak_subjects": weak_subjects,
        "class_subj_map": class_subj_map,
        "exam_history": exam_history,
        "exam_delta": exam_delta,
        "attendance_trend": attendance_trend,
        "assignments": assignments,
        "pending_count": pending_count,
        "upcoming_exams": upcoming_exams,
        "subject_chart_data": subject_chart_data,
        "exam_chart_data": exam_chart_data,
        "attendance_trend_data": attendance_trend_data,
        "comparison_chart_data": comparison_chart_data,
        "daily_study_hours": daily_study_hours,
        "live_prediction": live_prediction,
        "live_status": live_status,
        "recommended_weekly_hours": recommended_weekly_hours,
        "recommended_daily_hours": recommended_daily_hours,
    }


def _get_logged_in_student():
    """Fetch the authenticated student record from the session student_record_id."""
    student_record_id = session.get("student_record_id")
    return get_student_by_id(student_record_id) if student_record_id else None


def _resolve_parent_child():
    """Resolve the active child for a logged-in parent, returning (children, selected_child)."""
    children = get_students_for_parent(session.get("user_id"))
    if not children:
        return [], None

    requested_sid = request.args.get("student_id", "").strip()
    if requested_sid:
        for child in children:
            if child["student_id"].upper() == requested_sid.upper() or str(child["id"]) == requested_sid:
                return children, child
        abort(403)

    return children, children[0]


# -------------------- Admin Portal Routes --------------------


@app.route("/admin/dashboard")
@login_required
@roles_required("admin")
def admin_dashboard():
    """Render the clean Administrator Dashboard summary homepage."""
    students = get_all_students()
    class_exams = get_class_exam_averages()
    ctx = _build_cohort_dashboard_context(students, exam_rows=class_exams)
    return render_template(
        "admin/dashboard.html",
        page_title="Administrator Dashboard",
        **ctx,
    )


@app.route("/admin/students")
@login_required
@roles_required("admin")
def admin_students_page():
    """Render Admin student directory and management page."""
    return students_list()


@app.route("/admin/teachers")
@login_required
@roles_required("admin")
def admin_teachers_page():
    """Render Admin teacher accounts, assigned students, and subject assignments page."""
    users = get_all_users()
    teachers = [u for u in users if u["role"] == "teacher"]
    return render_template(
        "admin/teachers.html",
        page_title="Manage Teachers",
        teachers=teachers,
        students=get_all_students(),
        all_subjects=get_all_subjects(),
        teacher_links=get_teacher_links_map(),
        teacher_subject_links=get_teacher_subject_links_map(),
    )


@app.route("/admin/parents")
@login_required
@roles_required("admin")
def admin_parents_page():
    """Render Admin parent accounts and child linking page."""
    users = get_all_users()
    parents = [u for u in users if u["role"] == "parent"]
    return render_template(
        "admin/parents.html",
        page_title="Manage Parents",
        parents=parents,
        students=get_all_students(),
        parent_links=get_parent_links_map(),
    )


@app.route("/admin/analytics")
@login_required
@roles_required("admin")
def admin_analytics_page():
    """Render Admin analytics and comparison page."""
    return analytics_comparison()


@app.route("/admin/marks")
@login_required
@roles_required("admin")
def admin_marks_page():
    """Render Admin dedicated exam marks entry and inspection page."""
    students = get_all_students()
    selected_student = None
    requested_sid = request.args.get("student_id", "").strip()
    if requested_sid:
        selected_student = get_student_by_student_id(requested_sid)
        if selected_student is None and requested_sid.isdigit():
            selected_student = get_student_by_id(int(requested_sid))
    if selected_student is None and students:
        selected_student = students[0]

    subject_marks = get_student_subject_marks(selected_student["id"]) if selected_student else []
    return render_template(
        "admin/marks.html",
        page_title="Manage Exam Marks",
        students=students,
        selected_student=selected_student,
        all_subjects=get_all_subjects(),
        all_exams=get_all_exams(),
        subject_marks=subject_marks,
    )


@app.route("/admin/attendance")
@login_required
@roles_required("admin")
def admin_attendance_page():
    """Render Admin attendance management and trend overview page."""
    students = get_all_students()
    overall_att = get_overall_attendance_trend()
    attendance_trend_data = {
        "labels": [r["month_label"] for r in overall_att],
        "values": [r["avg_attendance"] for r in overall_att],
    }
    return render_template(
        "admin/attendance.html",
        page_title="Manage Attendance",
        students=students,
        attendance_trend_data=attendance_trend_data,
    )


@app.route("/admin/predictions")
@login_required
@roles_required("admin")
def admin_predictions_page():
    """Render Admin AI predictions overview and runner page."""
    return predict_performance()


@app.route("/admin/warnings")
@login_required
@roles_required("admin")
def admin_warnings_page():
    """Render Admin institution-wide early warning alerts page."""
    students = get_all_students()
    ctx = _build_cohort_dashboard_context(students)
    return render_template(
        "admin/warnings.html",
        page_title="Early Warnings Center",
        students=students,
        early_warning_students=ctx["early_warning_students"],
        at_risk_count=ctx["at_risk_count"],
    )


@app.route("/admin/courses", methods=["GET", "POST"])
@login_required
@roles_required("admin")
def admin_courses_page():
    """Allow Admin to view and register Subjects and Courses/Classes in the database."""
    if request.method == "POST":
        action = request.form.get("action", "").strip()
        if action == "add_subject":
            code = request.form.get("subject_code", "").strip().upper()
            name = request.form.get("subject_name", "").strip()
            if not code or not name:
                flash("Subject code and subject name are required.", "danger")
            else:
                try:
                    add_subject(code, name)
                    flash(f"Subject {code} - {name} added to database.", "success")
                except sqlite3.IntegrityError:
                    flash(f"Subject code '{code}' already exists.", "danger")
        elif action == "add_course":
            c_code = request.form.get("course_code", "").strip().upper()
            c_name = request.form.get("course_name", "").strip()
            cls_name = request.form.get("class_name", "").strip()
            if not c_code or not c_name or not cls_name:
                flash("Course code, course name, and class label are required.", "danger")
            else:
                try:
                    add_course(c_code, c_name, cls_name)
                    flash(f"Course/Class '{cls_name}' added to database.", "success")
                except sqlite3.IntegrityError:
                    flash(f"Course code '{c_code}' or class '{cls_name}' already exists.", "danger")
        return redirect(url_for("admin_courses_page"))

    return render_template(
        "admin/courses.html",
        page_title="Subjects & Classes",
        subjects=get_all_subjects(),
        courses=get_all_courses(),
    )


@app.route("/admin/students/<int:record_id>/toggle-status", methods=["POST"])
@login_required
@roles_required("admin")
def admin_toggle_student_status(record_id):
    """Allow Admin to activate or deactivate a student account and linked student login."""
    student = get_student_by_id(record_id)
    if student is None:
        flash("Student record not found.", "warning")
        return redirect(url_for("students_list"))
    new_state = not bool(student["is_active"])
    set_student_active(record_id, new_state)
    flash(
        f"Student {student['student_name']} ({student['student_id']}) is now {'Active' if new_state else 'Deactivated'}.",
        "info",
    )
    return redirect(url_for("students_list"))


@app.route("/admin/users/<int:user_id>/toggle-status", methods=["POST"])
@login_required
@roles_required("admin")
def admin_toggle_user_status(user_id):
    """Allow Admin to activate or deactivate a user login account (excluding self)."""
    if user_id == session.get("user_id"):
        flash("You cannot deactivate your own currently logged-in administrator account.", "danger")
        return redirect(url_for("users_management"))
    user = get_user_by_id(user_id)
    if user is None:
        flash("User account not found.", "warning")
        return redirect(url_for("users_management"))
    new_state = not bool(user["is_active"])
    set_user_active(user_id, new_state)
    flash(
        f"Account '{user['username']}' has been {'activated' if new_state else 'deactivated'}.",
        "info",
    )
    return redirect(url_for("users_management"))


# -------------------- Student Portal Routes --------------------


@app.route("/student/dashboard")
@login_required
@roles_required("student")
def student_dashboard():
    """Render the clean Student Dashboard summary homepage."""
    student = _get_logged_in_student()
    if student is None:
        flash("Your account is not linked to a student academic record yet.", "warning")
        return render_template("student/dashboard.html", page_title="My Student Dashboard", student=None)

    ctx = _build_student_portal_context(student)
    return render_template("student/dashboard.html", page_title="My Student Dashboard", **ctx)


@app.route("/student/progress")
@login_required
@roles_required("student")
def student_progress():
    """Render dedicated My Academic Progress page for the logged-in student."""
    student = _get_logged_in_student()
    if student is None:
        flash("Your account is not linked to a student academic record yet.", "warning")
        return redirect(url_for("student_dashboard"))
    ctx = _build_student_portal_context(student)
    return render_template("student/progress.html", page_title="My Academic Progress", **ctx)


@app.route("/student/subjects")
@login_required
@roles_required("student")
def student_subjects():
    """Render dedicated Subject Analysis page for the logged-in student."""
    student = _get_logged_in_student()
    if student is None:
        flash("Your account is not linked to a student academic record yet.", "warning")
        return redirect(url_for("student_dashboard"))
    ctx = _build_student_portal_context(student)
    return render_template("student/subjects.html", page_title="Subject Analysis", **ctx)


@app.route("/student/prediction", methods=["GET", "POST"])
@login_required
@roles_required("student")
def student_prediction():
    """Render dedicated AI Marks Prediction page and allow saving a new student prediction."""
    student = _get_logged_in_student()
    if student is None:
        flash("Your account is not linked to a student academic record yet.", "warning")
        return redirect(url_for("student_dashboard"))

    if request.method == "POST":
        live = _compute_live_prediction(student)
        if not live["available"]:
            flash(live["reason"] or "Insufficient academic data to generate a prediction.", "warning")
            return redirect(url_for("student_prediction"))
        predicted_marks = live["score"]
        status = classify_performance_status(predicted_marks)
        save_prediction(
            student_record_id=student["id"],
            student_id=student["student_id"],
            student_name=student["student_name"],
            previous_exam_marks=student["previous_exam_marks"],
            attendance_percentage=student["attendance_percentage"],
            assignment_marks=student["assignment_marks"],
            study_hours_per_week=student["study_hours_per_week"],
            predicted_final_marks=predicted_marks,
            performance_status=status,
            model_name=live["model_name"],
        )
        flash(f"Prediction generated and saved: {predicted_marks}/100 ({status}).", "success")
        return redirect(url_for("student_prediction"))

    ctx = _build_student_portal_context(student)
    return render_template("student/prediction.html", page_title="AI Marks Prediction", **ctx)


@app.route("/student/simulator")
@login_required
@roles_required("student")
def student_simulator():
    """Render dedicated What-If Performance Simulator page under Student Portal URL."""
    return _render_simulator("student/simulator.html")


@app.route("/student/chatbot")
@login_required
@roles_required("student")
def student_chatbot():
    """Render dedicated AI Academic Chatbot page under Student Portal URL."""
    return _render_chatbot("student/chatbot.html")


@app.route("/student/attendance")
@login_required
@roles_required("student")
def student_attendance():
    """Render dedicated Attendance & Assignments page for the logged-in student."""
    student = _get_logged_in_student()
    if student is None:
        flash("Your account is not linked to a student academic record yet.", "warning")
        return redirect(url_for("student_dashboard"))
    ctx = _build_student_portal_context(student)
    return render_template("student/attendance.html", page_title="Attendance & Assignments", **ctx)


@app.route("/student/assignments/<int:assignment_id>/submit", methods=["POST"])
@login_required
@roles_required("student")
def student_submit_assignment(assignment_id):
    """Allow a logged-in student to submit their own pending assignment without editing marks."""
    student = _get_logged_in_student()
    if student is None:
        flash("Your account is not linked to a student academic record.", "warning")
        return redirect(url_for("student_dashboard"))
    notes = request.form.get("submission_notes", "").strip()
    ok, msg = submit_student_assignment(assignment_id, student["id"], notes)
    flash(msg, "success" if ok else "danger")
    return redirect(url_for("student_attendance"))


@app.route("/student/attendance-calculator", methods=["GET", "POST"])
@login_required
@roles_required("student")
def student_attendance_calculator():
    """Render and process the interactive Attendance Shortage Calculator for the logged-in student."""
    student = _get_logged_in_student()
    if student is None:
        flash("Your account is not linked to a student academic record yet.", "warning")
        return render_template(
            "student/attendance_calculator.html",
            page_title="Attendance Shortage Calculator",
            student=None,
            official={"has_records": False, "attended": 0, "conducted": 0, "official_percentage": None},
            calc_result=None,
            calc_error="No student record is linked to your account.",
            form_values={},
        )

    official = get_student_attendance(student["id"])
    default_total = official["conducted"] if official["has_records"] else ""
    default_attended = official["attended"] if official["has_records"] else ""
    form_values = {
        "total_classes": default_total,
        "classes_attended": default_attended,
        "target_percentage": 75,
        "future_attended": 5,
        "future_missed": 0,
        "upcoming_window": 10,
        "calculation_mode": "Actual Attendance" if official["has_records"] else "Manual Calculation",
    }

    calc_error = None
    calc_result = None

    if request.method == "POST":
        raw_total = request.form.get("total_classes", "").strip()
        raw_attended = request.form.get("classes_attended", "").strip()
        raw_target = request.form.get("target_percentage", "75").strip()
        raw_f_att = request.form.get("future_attended", "0").strip() or "0"
        raw_f_miss = request.form.get("future_missed", "0").strip() or "0"
        raw_window = request.form.get("upcoming_window", "10").strip() or "10"

        form_values.update(
            {
                "total_classes": raw_total,
                "classes_attended": raw_attended,
                "target_percentage": raw_target,
                "future_attended": raw_f_att,
                "future_missed": raw_f_miss,
                "upcoming_window": raw_window,
                "calculation_mode": "Manual Calculation",
            }
        )

        calc_result, calc_error = validate_and_calculate_attendance(
            raw_total,
            raw_attended,
            raw_target,
            future_attended=raw_f_att,
            future_missed=raw_f_miss,
            upcoming_window=raw_window,
        )
        if calc_error:
            flash(calc_error, "danger")
    elif official["has_records"]:
        calc_result, calc_error = validate_and_calculate_attendance(
            official["conducted"],
            official["attended"],
            75.0,
            future_attended=5,
            future_missed=0,
            upcoming_window=10,
        )

    return render_template(
        "student/attendance_calculator.html",
        page_title="Attendance Shortage Calculator",
        student=student,
        official=official,
        calc_result=calc_result,
        calc_error=calc_error,
        form_values=form_values,
    )


@app.route("/api/student/attendance-calculator", methods=["POST"])
@login_required
@roles_required("student")
def student_attendance_calculator_api():
    """Live JSON API endpoint for Attendance Shortage Calculator without altering SQLite attendance."""
    student = _get_logged_in_student()
    if student is None:
        return jsonify({"ok": False, "error": "No student record linked to account."}), 404

    payload = request.get_json(silent=True) or {}
    result, err = validate_and_calculate_attendance(
        payload.get("total_classes"),
        payload.get("classes_attended"),
        payload.get("target_percentage", 75.0),
        future_attended=payload.get("future_attended", 0),
        future_missed=payload.get("future_missed", 0),
        upcoming_window=payload.get("upcoming_window", 10),
    )
    if err:
        return jsonify({"ok": False, "error": err}), 400
    return jsonify({"ok": True, "result": result}), 200


# -------------------- Teacher Portal Routes --------------------


@app.route("/teacher/dashboard")
@login_required
@roles_required("teacher")
def teacher_dashboard():
    """Render the clean Teacher Dashboard summary homepage."""
    user_id = session.get("user_id")
    students = get_students_for_teacher(user_id)
    assigned_subjects = get_subjects_for_teacher(user_id)
    ctx = _build_cohort_dashboard_context(students)
    return render_template(
        "teacher/dashboard.html",
        page_title="Teacher Dashboard",
        students=students,
        assigned_subjects=assigned_subjects,
        **ctx,
    )


@app.route("/teacher/students")
@login_required
@roles_required("teacher")
def teacher_students_page():
    """Render dedicated My Authorized Students page for teachers."""
    students = get_students_for_teacher(session.get("user_id"))
    ctx = _build_cohort_dashboard_context(students)
    return render_template(
        "teacher/students.html",
        page_title="My Students",
        students=students,
        latest_predictions=ctx["latest_predictions"],
        student_analytics=ctx["student_analytics"],
    )


@app.route("/teacher/marks", methods=["GET"])
@login_required
@roles_required("teacher")
def teacher_marks_page():
    """Render dedicated Manage Marks page for authorized students and assigned subjects."""
    user_id = session.get("user_id")
    students = get_students_for_teacher(user_id)
    assigned_subjects = get_subjects_for_teacher(user_id)
    all_exams = get_all_exams()

    selected_student = None
    requested_sid = request.args.get("student_id", "").strip()
    if requested_sid:
        for s in students:
            if s["student_id"].upper() == requested_sid.upper() or str(s["id"]) == requested_sid:
                selected_student = s
                break
        if selected_student is None:
            abort(403)
    elif students:
        selected_student = students[0]

    assigned_codes = {sub["subject_code"] for sub in assigned_subjects}
    subject_marks = (
        [
            row
            for row in get_student_subject_marks(selected_student["id"])
            if row["subject_code"] in assigned_codes
        ]
        if selected_student
        else []
    )
    return render_template(
        "teacher/marks.html",
        page_title="Manage Marks",
        students=students,
        selected_student=selected_student,
        assigned_subjects=assigned_subjects,
        all_exams=all_exams,
        subject_marks=subject_marks,
    )


@app.route("/teacher/attendance", methods=["GET"])
@login_required
@roles_required("teacher")
def teacher_attendance_page():
    """Render dedicated Manage Attendance page scoped to a teacher's authorized students."""
    students = get_students_for_teacher(session.get("user_id"))
    month_buckets = {}
    for s in students:
        for att_row in get_student_attendance_trend(s["id"]):
            key = (att_row["month_order"], att_row["month_label"])
            month_buckets.setdefault(key, []).append(float(att_row["attendance_percentage"]))
    sorted_months = sorted(month_buckets.keys())
    attendance_trend_data = {
        "labels": [k[1] for k in sorted_months],
        "values": [round(sum(month_buckets[k]) / len(month_buckets[k]), 1) for k in sorted_months],
    }
    return render_template(
        "teacher/attendance.html",
        page_title="Manage Attendance",
        students=students,
        attendance_trend_data=attendance_trend_data,
    )


@app.route("/teacher/assignments", methods=["GET"])
@login_required
@roles_required("teacher")
def teacher_assignments_page():
    """Render dedicated Assignments management page scoped to teacher's students & subjects."""
    user_id = session.get("user_id")
    return render_template(
        "teacher/assignments.html",
        page_title="Manage Assignments",
        students=get_students_for_teacher(user_id),
        assigned_subjects=get_subjects_for_teacher(user_id),
        teacher_assignments=get_assignments_for_teacher(user_id),
    )


@app.route("/teacher/subjects")
@login_required
@roles_required("teacher")
def teacher_subjects_page():
    """Render dedicated Subject Analysis page for a teacher's assigned subjects."""
    user_id = session.get("user_id")
    students = get_students_for_teacher(user_id)
    assigned_subjects = get_subjects_for_teacher(user_id)
    ctx = _build_cohort_dashboard_context(students)

    subject_scores = {sub["subject_code"]: [] for sub in assigned_subjects}
    for s in students:
        for sub in ctx["student_analytics"][s["id"]]["subject_summary"]:
            if sub["subject_code"] in subject_scores:
                subject_scores[sub["subject_code"]].append(float(sub["avg_percentage"]))

    subject_cards = []
    for sub in assigned_subjects:
        vals = subject_scores.get(sub["subject_code"], [])
        cohort_avg = round(sum(vals) / len(vals), 1) if vals else 0.0
        subject_cards.append(
            {
                "subject_code": sub["subject_code"],
                "subject_name": sub["subject_name"],
                "cohort_avg": cohort_avg,
            }
        )

    class_avgs = {r["subject_code"]: r["class_avg"] for r in get_class_subject_averages()}
    subject_chart_data = {
        "labels": [c["subject_name"] for c in subject_cards],
        "student_scores": [c["cohort_avg"] for c in subject_cards],
        "class_averages": [class_avgs.get(c["subject_code"], 0) for c in subject_cards],
        "compare_label": None,
        "compare_scores": [],
    }
    exam_chart_data = {
        "labels": ctx["exam_trend_data"]["labels"],
        "student_scores": ctx["exam_trend_data"]["values"],
        "class_averages": ctx["exam_trend_data"]["values"],
        "compare_label": None,
        "compare_scores": [],
    }

    return render_template(
        "teacher/subjects.html",
        page_title="Subject Analysis",
        subject_cards=subject_cards,
        subject_chart_data=subject_chart_data,
        exam_chart_data=exam_chart_data,
    )


@app.route("/teacher/performance")
@login_required
@roles_required("teacher")
def teacher_performance_page():
    """Render dedicated Performance Predictions & Early Warnings page for assigned students."""
    students = get_students_for_teacher(session.get("user_id"))
    ctx = _build_cohort_dashboard_context(students)
    latest_preds = ctx["latest_predictions"]

    chart_rows = []
    for s in reversed(students[:10]):
        pred = latest_preds.get(s["id"])
        pred_val = (
            float(pred["predicted_final_marks"])
            if pred
            else _compute_live_prediction(s)["score"]
        )
        chart_rows.append(
            {
                "name": s["student_name"],
                "prev": float(s["previous_exam_marks"]),
                "pred": pred_val,
                "actual": s["actual_final_marks"],
            }
        )

    comparison_chart_data = {
        "labels": [r["name"] for r in chart_rows],
        "previous_marks": [r["prev"] for r in chart_rows],
        "predicted_marks": [r["pred"] for r in chart_rows],
        "actual_marks": [r["actual"] for r in chart_rows],
    }

    return render_template(
        "teacher/performance.html",
        page_title="Performance & Early Warnings",
        students=students,
        latest_predictions=latest_preds,
        student_analytics=ctx["student_analytics"],
        early_warning_students=ctx["early_warning_students"],
        comparison_chart_data=comparison_chart_data,
    )


# -------------------- Parent Portal Routes --------------------


def _render_parent_page(template_name, page_title):
    """Shared read-only renderer for all Parent Portal pages with strict child ownership enforcement."""
    children, selected_child = _resolve_parent_child()
    if selected_child is None:
        flash("No child student record is linked to your parent account yet.", "warning")
        return render_template(
            template_name,
            page_title=page_title,
            children=[],
            selected_child=None,
        )

    ctx = _build_student_portal_context(selected_child)
    subject_marks = get_student_subject_marks(selected_child["id"])
    return render_template(
        template_name,
        page_title=page_title,
        children=children,
        selected_child=selected_child,
        subject_marks=subject_marks,
        **ctx,
    )


@app.route("/parent/dashboard")
@login_required
@roles_required("parent")
def parent_dashboard():
    """Render the clean Parent Dashboard summary homepage for linked child(ren)."""
    return _render_parent_page("parent/dashboard.html", "Parent Dashboard")


@app.route("/parent/progress")
@login_required
@roles_required("parent")
def parent_progress_page():
    """Render dedicated Child Progress Overview page for parents."""
    return _render_parent_page("parent/progress.html", "Child's Progress")


@app.route("/parent/marks")
@login_required
@roles_required("parent")
def parent_marks_page():
    """Render dedicated Marks and Results page for parents."""
    return _render_parent_page("parent/marks.html", "Marks and Results")


@app.route("/parent/attendance")
@login_required
@roles_required("parent")
def parent_attendance_page():
    """Render dedicated Child Attendance page for parents."""
    return _render_parent_page("parent/attendance.html", "Child Attendance")


@app.route("/parent/recommendations")
@login_required
@roles_required("parent")
def parent_recommendations_page():
    """Render dedicated Study Recommendations page for parents."""
    return _render_parent_page("parent/recommendations.html", "Study Recommendations")


@app.route("/parent/warnings")
@login_required
@roles_required("parent")
def parent_warnings_page():
    """Render dedicated Early Warnings page for parents."""
    return _render_parent_page("parent/warnings.html", "Early Warnings")


@app.route("/students")
@login_required
@roles_required("admin", "teacher")
def students_list():
    """Render student management page scoped to Admin (all) or Teacher (authorized)."""
    role = session.get("role")
    search_q = request.args.get("q", "").strip()
    if role == "teacher":
        students = get_students_for_teacher(session.get("user_id"))
        if search_q:
            ql = search_q.lower()
            students = [
                s for s in students
                if ql in (s["student_name"] or "").lower()
                or ql in (s["student_id"] or "").lower()
                or ql in (s["email"] or "").lower()
                or ql in (s["class_name"] or "").lower()
            ]
    else:
        students = get_all_students(include_inactive=True, search_q=search_q)

    latest_predictions = get_latest_predictions_map()
    risk_map = {
        s["id"]: evaluate_early_warnings(
            s,
            latest_prediction=latest_predictions.get(s["id"]),
            exam_history=get_student_exam_history(s["id"]),
            subject_summary=get_student_subject_summary(s["id"]),
        )
        for s in students
    }
    return render_template(
        "students.html",
        page_title="Students",
        students=students,
        risk_map=risk_map,
        search_q=search_q,
        courses=get_all_courses(),
        open_add_modal=False,
    )


@app.route("/students/add", methods=["GET", "POST"])
@login_required
@roles_required("admin", "teacher")
def add_student_route():
    """Handle displaying or submitting the Add Student form."""
    if request.method == "GET":
        role = session.get("role")
        students = (
            get_students_for_teacher(session.get("user_id"))
            if role == "teacher"
            else get_all_students()
        )
        latest_predictions = get_latest_predictions_map()
        risk_map = {
            s["id"]: evaluate_early_warnings(
                s,
                latest_prediction=latest_predictions.get(s["id"]),
                exam_history=get_student_exam_history(s["id"]),
                subject_summary=get_student_subject_summary(s["id"]),
            )
            for s in students
        }
        return render_template(
            "students.html",
            page_title="Add Student",
            students=students,
            risk_map=risk_map,
            search_q="",
            courses=get_all_courses(),
            open_add_modal=True,
        )

    parsed, error = parse_and_validate_student_form(request.form)
    if error:
        flash(error, "danger")
        return redirect(url_for("add_student_route"))

    if parsed["email"]:
        if get_student_by_email(parsed["email"]) is not None or get_user_by_email(parsed["email"]) is not None:
            flash(f"Email '{parsed['email']}' is already registered in the system.", "danger")
            return redirect(url_for("add_student_route"))

    login_username = request.form.get("login_username", "").strip()
    login_password = request.form.get("login_password", "").strip()
    if login_username or login_password:
        if not login_username or len(login_password) < 6:
            flash("To create a student login account, provide a username and a password of at least 6 characters.", "danger")
            return redirect(url_for("add_student_route"))
        if get_user_by_username(login_username) is not None:
            flash(f"Username '{login_username}' is already taken.", "danger")
            return redirect(url_for("add_student_route"))

    try:
        record_id = add_student(**parsed)
        if session.get("role") == "teacher":
            link_teacher_student(session.get("user_id"), record_id)

        if login_username and login_password:
            create_user(
                login_username,
                login_password,
                "student",
                student_record_id=record_id,
                email=parsed["email"],
                full_name=parsed["student_name"],
            )
            flash(
                f"Student '{parsed['student_name']}' ({parsed['student_id']}) registered with login username '{login_username}'.",
                "success",
            )
        else:
            flash(
                f"Student '{parsed['student_name']}' ({parsed['student_id']}) added successfully. "
                "Create or link their login credentials under User Accounts.",
                "success",
            )
    except sqlite3.IntegrityError:
        flash(f"A student with ID '{parsed['student_id']}' or email already exists.", "danger")
        return redirect(url_for("add_student_route"))

    return redirect(url_for("students_list"))


@app.route("/students/<int:record_id>/edit", methods=["GET", "POST"])
@login_required
@roles_required("admin", "teacher")
def edit_student_route(record_id):
    """Allow Admin or authorized Teacher to edit an existing student's academic record."""
    if not can_access_student(record_id):
        abort(403)
    student = get_student_by_id(record_id)
    if student is None:
        flash("Student record not found.", "warning")
        return redirect(url_for("students_list"))

    if request.method == "POST":
        parsed, error = parse_and_validate_student_form(request.form)
        if error:
            flash(error, "danger")
            return redirect(url_for("edit_student_route", record_id=record_id))

        try:
            update_student(record_id=record_id, **parsed)
            flash(f"Updated record for {parsed['student_name']} ({parsed['student_id']}).", "success")
            return redirect(url_for("student_detail", record_id=record_id))
        except sqlite3.IntegrityError:
            flash(f"Another student already uses ID '{parsed['student_id']}'.", "danger")
            return redirect(url_for("edit_student_route", record_id=record_id))

    return render_template(
        "edit_student.html",
        page_title=f"Edit Student - {student['student_name']}",
        student=student,
    )


@app.route("/students/<int:record_id>/marks", methods=["POST"])
@login_required
@roles_required("admin", "teacher")
def update_subject_mark_route(record_id):
    """Allow Admin or authorized Teacher to record or update a subject exam mark."""
    if not can_access_student(record_id):
        abort(403)
    student = get_student_by_id(record_id)
    if student is None:
        flash("Student record not found.", "warning")
        return redirect(url_for("students_list"))

    try:
        subject_id = int(request.form.get("subject_id", ""))
        exam_id = int(request.form.get("exam_id", ""))
        marks_obtained = float(request.form.get("marks_obtained", ""))
    except ValueError:
        flash("Please provide valid subject, exam, and numeric mark values.", "danger")
        return redirect(url_for("student_detail", record_id=record_id))

    if session.get("role") == "teacher" and not is_teacher_assigned_subject(session.get("user_id"), subject_id):
        abort(403)

    if not (0 <= marks_obtained <= 100):
        flash("Marks obtained must be between 0 and 100.", "danger")
        return redirect(url_for("student_detail", record_id=record_id))

    try:
        upsert_subject_mark(record_id, subject_id, exam_id, marks_obtained, 100.0)
        flash("Subject exam mark saved and exam average updated.", "success")
    except sqlite3.IntegrityError:
        flash("Invalid subject or exam selected.", "danger")

    if request.form.get("next") == "teacher_dashboard":
        return redirect(url_for("teacher_dashboard"))
    return redirect(url_for("student_detail", record_id=record_id))


@app.route("/teacher/marks", methods=["POST"])
@login_required
@roles_required("admin", "teacher")
def teacher_marks_manage():
    """Handle Teacher/Admin marks submission."""
    try:
        record_id = int(request.form.get("student_record_id", ""))
        subject_id = int(request.form.get("subject_id", ""))
        exam_id = int(request.form.get("exam_id", ""))
        marks_obtained = float(request.form.get("marks_obtained", ""))
    except ValueError:
        flash("Invalid student, subject, exam, or mark input.", "danger")
        return _redirect_after_manage_post()

    if not can_access_student(record_id):
        abort(403)
    if session.get("role") == "teacher" and not is_teacher_assigned_subject(session.get("user_id"), subject_id):
        abort(403)
    if not (0 <= marks_obtained <= 100):
        flash("Marks must be between 0 and 100.", "danger")
        return _redirect_after_manage_post()

    upsert_subject_mark(record_id, subject_id, exam_id, marks_obtained, 100.0)
    flash("Examination mark saved successfully.", "success")
    return _redirect_after_manage_post()


@app.route("/teacher/attendance", methods=["POST"])
@login_required
@roles_required("admin", "teacher")
def teacher_attendance_manage():
    """Handle Teacher/Admin monthly attendance updates."""
    try:
        record_id = int(request.form.get("student_record_id", ""))
        classes_attended = int(request.form.get("classes_attended", ""))
        total_classes = int(request.form.get("total_classes", ""))
    except ValueError:
        flash("Invalid student or attendance counts.", "danger")
        return _redirect_after_manage_post()

    if not can_access_student(record_id):
        abort(403)
    month_label = request.form.get("month_label", "").strip()
    month_order_map = {"Aug": 1, "Sep": 2, "Oct": 3, "Nov": 4, "Dec": 5}
    if not month_label or total_classes <= 0 or classes_attended < 0 or classes_attended > total_classes:
        flash("Provide a valid month and attended/total class counts.", "danger")
        return _redirect_after_manage_post()

    pct = upsert_attendance_record(
        record_id, month_label, month_order_map.get(month_label, 6), classes_attended, total_classes
    )
    flash(f"Attendance updated for {month_label} (Overall: {pct}%).", "success")
    return _redirect_after_manage_post()


@app.route("/teacher/assignments", methods=["POST"])
@login_required
@roles_required("admin", "teacher")
def teacher_assignments_manage():
    """Handle Teacher/Admin assignment creation or grading."""
    try:
        record_id = int(request.form.get("student_record_id", ""))
        subject_id = int(request.form.get("subject_id", ""))
    except ValueError:
        flash("Invalid student or subject selected.", "danger")
        return _redirect_after_manage_post()

    if not can_access_student(record_id):
        abort(403)
    if session.get("role") == "teacher" and not is_teacher_assigned_subject(session.get("user_id"), subject_id):
        abort(403)

    title = request.form.get("title", "").strip()
    due_date = request.form.get("due_date", "").strip() or "2026-12-10"
    status = request.form.get("status", "Pending").strip()
    raw_marks = request.form.get("marks_obtained", "").strip()

    if not title or status not in ("Pending", "Submitted", "Graded"):
        flash("Assignment title and valid status are required.", "danger")
        return _redirect_after_manage_post()

    marks_obtained = None
    if raw_marks:
        try:
            marks_obtained = float(raw_marks)
        except ValueError:
            flash("Assignment marks must be numeric.", "danger")
            return _redirect_after_manage_post()
        if not (0 <= marks_obtained <= 100):
            flash("Assignment marks must be between 0 and 100.", "danger")
            return _redirect_after_manage_post()
        status = "Graded"

    add_or_update_assignment(record_id, subject_id, title, due_date, marks_obtained, status)
    flash(f"Assignment '{title}' saved.", "success")
    return _redirect_after_manage_post()


@app.route("/students/<int:record_id>/attendance", methods=["POST"])
@login_required
@roles_required("admin", "teacher")
def update_attendance_route(record_id):
    """Allow Admin or authorized Teacher to record or update a monthly attendance entry."""
    if not can_access_student(record_id):
        abort(403)
    student = get_student_by_id(record_id)
    if student is None:
        flash("Student record not found.", "warning")
        return redirect(url_for("students_list"))

    month_label = request.form.get("month_label", "").strip()
    month_order_map = {"Aug": 1, "Sep": 2, "Oct": 3, "Nov": 4, "Dec": 5}
    if not month_label:
        flash("Month label is required.", "danger")
        return redirect(url_for("student_detail", record_id=record_id))

    try:
        classes_attended = int(request.form.get("classes_attended", ""))
        total_classes = int(request.form.get("total_classes", ""))
    except ValueError:
        flash("Classes attended and total classes must be whole numbers.", "danger")
        return redirect(url_for("student_detail", record_id=record_id))

    if total_classes <= 0 or classes_attended < 0 or classes_attended > total_classes:
        flash("Classes attended must be between 0 and total classes.", "danger")
        return redirect(url_for("student_detail", record_id=record_id))

    new_overall = upsert_attendance_record(
        record_id,
        month_label,
        month_order_map.get(month_label, 6),
        classes_attended,
        total_classes,
    )
    flash(f"Attendance for {month_label} saved. Overall attendance is now {new_overall}%.", "success")
    return redirect(url_for("student_detail", record_id=record_id))


@app.route("/students/<int:record_id>")
@login_required
def student_detail(record_id):
    """Display full academic profile, subject analytics, exam history, warnings, and predictions."""
    if not can_access_student(record_id):
        abort(403)

    student = get_student_by_id(record_id)
    if student is None:
        flash("Student record not found.", "warning")
        if session.get("role") in ("student", "parent"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("students_list"))

    predictions = get_predictions_for_student(record_id)
    latest_prediction = predictions[0] if predictions else None
    bundle = _build_student_analytics_bundle(student, latest_prediction)
    subject_marks = get_student_subject_marks(record_id)
    attendance_trend = get_student_attendance_trend(record_id)
    class_subject_avgs = get_class_subject_averages(student["class_name"])
    class_exam_avgs = get_class_exam_averages(student["class_name"])

    class_subj_map = {r["subject_code"]: r["class_avg"] for r in class_subject_avgs}
    subject_chart_data = {
        "labels": [r["subject_name"] for r in reversed(bundle["subject_summary"])],
        "student_scores": [r["avg_percentage"] for r in reversed(bundle["subject_summary"])],
        "class_averages": [
            class_subj_map.get(r["subject_code"], 0)
            for r in reversed(bundle["subject_summary"])
        ],
    }

    class_exam_map = {r["exam_name"]: r["class_avg"] for r in class_exam_avgs}
    exam_chart_data = {
        "labels": [e["exam_name"] for e in bundle["exam_history"]],
        "student_scores": [e["avg_percentage"] for e in bundle["exam_history"]],
        "class_averages": [
            class_exam_map.get(e["exam_name"], 0) for e in bundle["exam_history"]
        ],
    }

    return render_template(
        "student_detail.html",
        page_title=f"Student - {student['student_name']}",
        student=student,
        predictions=predictions,
        latest_prediction=latest_prediction,
        warning_info=bundle["warning"],
        recommendations_info=bundle["recommendations"],
        subject_marks=subject_marks,
        subject_summary=bundle["subject_summary"],
        exam_history=bundle["exam_history"],
        attendance_trend=attendance_trend,
        assignments=get_assignments_for_student(record_id),
        subject_chart_data=subject_chart_data,
        exam_chart_data=exam_chart_data,
        all_subjects=(
            get_subjects_for_teacher(session.get("user_id"))
            if session.get("role") == "teacher"
            else get_all_subjects()
        ),
        all_exams=get_all_exams(),
    )


@app.route("/analytics")
@login_required
def analytics_comparison():
    """Subject-wise analytics and performance comparison page with role-scoped access."""
    role = session.get("role")
    user_id = session.get("user_id")
    permitted = resolve_permitted_students(role, user_id, session.get("student_record_id"))

    if not permitted:
        flash("No student records available for comparison.", "warning")
        return redirect(url_for("dashboard"))

    raw_student_id = request.args.get("student_id", "").strip()
    if raw_student_id:
        try:
            target_id = int(raw_student_id)
        except ValueError:
            flash("Invalid student selection.", "warning")
            target_id = permitted[0]["id"]
        if not can_access_student(target_id):
            abort(403)
        selected_student = get_student_by_id(target_id)
        if selected_student is None:
            selected_student = permitted[0]
    else:
        selected_student = permitted[0]

    # Optional peer comparison only permitted for Admin and Teacher
    compare_student = None
    raw_compare_id = request.args.get("compare_id", "").strip()
    if raw_compare_id and role in ("admin", "teacher"):
        try:
            cid = int(raw_compare_id)
            if cid != selected_student["id"]:
                compare_student = get_student_by_id(cid)
        except ValueError:
            compare_student = None
    elif raw_compare_id and role not in ("admin", "teacher"):
        abort(403)

    latest_preds = get_latest_predictions_map()
    bundle = _build_student_analytics_bundle(
        selected_student, latest_preds.get(selected_student["id"])
    )

    class_subject_avgs = get_class_subject_averages(selected_student["class_name"])
    class_exam_avgs = get_class_exam_averages(selected_student["class_name"])
    class_subj_map = {r["subject_code"]: r["class_avg"] for r in class_subject_avgs}
    class_exam_map = {r["exam_name"]: r["class_avg"] for r in class_exam_avgs}

    ordered_subjects = list(reversed(bundle["subject_summary"]))
    subject_comp_data = {
        "labels": [s["subject_name"] for s in ordered_subjects],
        "student_scores": [s["avg_percentage"] for s in ordered_subjects],
        "class_averages": [class_subj_map.get(s["subject_code"], 0) for s in ordered_subjects],
        "compare_label": compare_student["student_name"] if compare_student else None,
        "compare_scores": [],
    }
    if compare_student is not None:
        comp_subj_map = {
            r["subject_code"]: r["avg_percentage"]
            for r in get_student_subject_summary(compare_student["id"])
        }
        subject_comp_data["compare_scores"] = [
            comp_subj_map.get(s["subject_code"], 0) for s in ordered_subjects
        ]

    exam_comp_data = {
        "labels": [e["exam_name"] for e in bundle["exam_history"]],
        "student_scores": [e["avg_percentage"] for e in bundle["exam_history"]],
        "class_averages": [class_exam_map.get(e["exam_name"], 0) for e in bundle["exam_history"]],
        "compare_label": compare_student["student_name"] if compare_student else None,
        "compare_scores": [],
    }
    if compare_student is not None:
        comp_exam_map = {
            r["exam_name"]: r["avg_percentage"]
            for r in get_student_exam_history(compare_student["id"])
        }
        exam_comp_data["compare_scores"] = [
            comp_exam_map.get(e["exam_name"], 0) for e in bundle["exam_history"]
        ]

    att_trend = get_student_attendance_trend(selected_student["id"])
    attendance_chart_data = {
        "labels": [r["month_label"] for r in att_trend],
        "values": [r["attendance_percentage"] for r in att_trend],
    }

    return render_template(
        "analytics.html",
        page_title="Subject & Performance Comparison",
        students=permitted,
        selected_student=selected_student,
        compare_student=compare_student,
        subject_summary=bundle["subject_summary"],
        exam_history=bundle["exam_history"],
        recommendations_info=bundle["recommendations"],
        warning_info=bundle["warning"],
        subject_comp_data=subject_comp_data,
        exam_comp_data=exam_comp_data,
        attendance_chart_data=attendance_chart_data,
    )


@app.route("/predict", methods=["GET", "POST"])
@login_required
def predict_performance():
    """Predict final exam marks for a selected student using the trained ML model."""
    role = session.get("role")
    user_id = session.get("user_id")
    students = resolve_permitted_students(role, user_id, session.get("student_record_id"))

    if request.method == "POST":
        raw_student_id = request.form.get("student_id", "").strip()
        if not raw_student_id:
            flash("Please select a student before running a prediction.", "warning")
            return redirect(url_for("predict_performance"))

        try:
            student_record_id = int(raw_student_id)
        except ValueError:
            flash("Invalid student selection.", "danger")
            return redirect(url_for("predict_performance"))

        if not can_access_student(student_record_id):
            abort(403)

        student = get_student_by_id(student_record_id)
        if student is None:
            flash("Selected student was not found in the database.", "warning")
            return redirect(url_for("predict_performance"))

        required_fields = [
            "previous_exam_marks",
            "attendance_percentage",
            "assignment_marks",
            "study_hours_per_week",
        ]
        missing_fields = [
            field for field in required_fields if student[field] is None
        ]
        if missing_fields:
            flash(
                f"Cannot predict performance: missing {', '.join(missing_fields)} for {student['student_name']}.",
                "danger",
            )
            return redirect(url_for("predict_performance", student_id=student["id"]))

        try:
            result = predict_student_details(
                {
                    "previous_exam_marks": student["previous_exam_marks"],
                    "attendance_percentage": student["attendance_percentage"],
                    "assignment_marks": student["assignment_marks"],
                    "study_hours_per_week": student["study_hours_per_week"],
                    "course": student["course"] if "course" in student.keys() else "",
                    "class_name": student["class_name"],
                }
            )
            predicted_marks = result["predicted_final_marks"]
            status = classify_performance_status(predicted_marks)
            model_name = result.get("selected_model", "Trained Model")

            prediction_id = save_prediction(
                student_record_id=student["id"],
                student_id=student["student_id"],
                student_name=student["student_name"],
                previous_exam_marks=student["previous_exam_marks"],
                attendance_percentage=student["attendance_percentage"],
                assignment_marks=student["assignment_marks"],
                study_hours_per_week=student["study_hours_per_week"],
                predicted_final_marks=predicted_marks,
                performance_status=status,
                model_name=model_name,
            )
            flash(
                f"Prediction generated and saved for {student['student_name']}: {predicted_marks}/100 ({status}).",
                "success",
            )
            return redirect(
                url_for(
                    "predict_performance",
                    student_id=student["id"],
                    prediction_id=prediction_id,
                )
            )
        except FileNotFoundError as exc:
            flash(str(exc), "danger")
        except ValueError as exc:
            flash(f"Invalid student metric value: {exc}", "danger")
        except Exception as exc:
            flash(f"Prediction failed due to an unexpected error: {exc}", "danger")

        return redirect(url_for("predict_performance", student_id=student["id"]))

    # GET request
    selected_student = None
    raw_selected_id = (
        request.args.get("student_id", "").strip()
        or request.args.get("student_record_id", "").strip()
    )
    if raw_selected_id:
        try:
            requested_id = int(raw_selected_id)
            if not can_access_student(requested_id):
                abort(403)
            selected_student = get_student_by_id(requested_id)
            if selected_student is None:
                flash("Selected student record was not found.", "warning")
        except ValueError:
            flash("Invalid student ID parameter.", "warning")
    elif role in ("student", "parent") and students:
        selected_student = students[0]

    active_prediction = None
    raw_prediction_id = request.args.get("prediction_id", "").strip()
    if raw_prediction_id:
        try:
            candidate_pred = get_prediction_by_id(int(raw_prediction_id))
            if candidate_pred is not None:
                if not can_access_student(candidate_pred["student_record_id"]):
                    abort(403)
                active_prediction = candidate_pred
        except ValueError:
            active_prediction = None

    permitted_ids = {s["id"] for s in students}
    if role in ("student", "parent"):
        recent_predictions = []
        for s in students:
            recent_predictions.extend(get_predictions_for_student(s["id"]))
        recent_predictions.sort(key=lambda r: r["id"], reverse=True)
        latest_predictions = [
            row
            for sid, row in get_latest_predictions_map().items()
            if sid in permitted_ids
        ]
    else:
        recent_predictions = get_recent_predictions(limit=15)
        latest_predictions = list(get_latest_predictions_map().values())

    if active_prediction is not None and not latest_predictions:
        chart_rows = [active_prediction]
    else:
        chart_rows = list(reversed(latest_predictions[:10]))

    student_actual_map = {s["id"]: s["actual_final_marks"] for s in students}
    comparison_chart_data = {
        "labels": [row["student_name"] for row in chart_rows],
        "previous_marks": [row["previous_exam_marks"] for row in chart_rows],
        "predicted_marks": [row["predicted_final_marks"] for row in chart_rows],
        "actual_marks": [student_actual_map.get(row["student_record_id"]) for row in chart_rows],
    }

    active_warning_info = None
    active_recommendations_info = None
    active_actual_marks = None
    if active_prediction is not None:
        pred_student = get_student_by_id(active_prediction["student_record_id"])
        if pred_student is not None:
            active_actual_marks = pred_student["actual_final_marks"]
            bundle = _build_student_analytics_bundle(pred_student, active_prediction)
            active_warning_info = bundle["warning"]
            active_recommendations_info = bundle["recommendations"]

    model_metadata = load_metadata()

    return render_template(
        "predict.html",
        page_title="Predict Student Performance",
        students=students,
        selected_student=selected_student,
        active_prediction=active_prediction,
        active_actual_marks=active_actual_marks,
        active_warning_info=active_warning_info,
        active_recommendations_info=active_recommendations_info,
        recent_predictions=recent_predictions,
        comparison_chart_data=comparison_chart_data,
        student_actual_map=student_actual_map,
        model_metadata=model_metadata,
    )


def _render_chatbot(template_name="chatbot.html"):
    """Shared role-scoped Academic AI Chatbot page renderer."""
    role = session.get("role")
    user_id = session.get("user_id")
    students = sorted(
        resolve_permitted_students(role, user_id, session.get("student_record_id")),
        key=lambda s: s["student_id"],
    )
    db_rows = get_chatbot_history_for_user(user_id, limit=15)
    chat_history = []
    for row in db_rows:
        chat_history.append({"sender": "You", "text": row["question"], "is_user": True})
        chat_history.append(
            {
                "sender": f"EduPredict AI ({row['context_label'] or 'Assistant'})",
                "text": row["reply"],
                "is_user": False,
            }
        )
    initial_question = request.args.get("q", "").strip()

    requested_context = request.args.get("student_id", "").strip()
    if role in ("admin", "teacher"):
        selected_context = requested_context if requested_context else "class_summary"
    elif students:
        selected_context = students[0]["student_id"]
    else:
        selected_context = ""

    return render_template(
        template_name,
        page_title="AI Academic Chatbot",
        students=students,
        selected_context=selected_context,
        chat_history=chat_history,
        initial_question=initial_question,
        has_external_api=bool(os.environ.get("OPENAI_API_KEY", "").strip()),
    )


@app.route("/chatbot")
@login_required
def chatbot_page():
    """Render the role-scoped Academic AI Chatbot assistant page."""
    return _render_chatbot("chatbot.html")


@app.route("/chatbot/clear", methods=["POST"])
@login_required
def chatbot_clear():
    """Clear the authenticated user's chatbot conversation history."""
    session.pop("chat_history", None)
    clear_chatbot_history_for_user(session.get("user_id"))
    return jsonify({"ok": True})


@app.route("/api/chatbot", methods=["POST"])
@login_required
def chatbot_api():
    """Process chatbot queries using only the authenticated user's permitted SQLite records."""
    payload = request.get_json(silent=True) or {}
    question = (payload.get("question") or "").strip()
    if not question:
        return jsonify({"ok": False, "error": "Please enter a non-empty academic question."}), 400

    role = session.get("role")
    raw_target = payload.get("student_id")
    target_str = str(raw_target).strip() if raw_target not in (None, "") else ""
    target_identifier = None

    if target_str.lower() == "class_summary":
        if role not in ("admin", "teacher"):
            return jsonify(
                {
                    "ok": False,
                    "error": "Access denied: Class Summary is only available to teachers and administrators.",
                }
            ), 403
        target_identifier = "class_summary"
    elif target_str:
        student = get_student_by_student_id(target_str)
        if student is None and target_str.isdigit():
            student = get_student_by_id(int(target_str))

        if student is None:
            # Distinguish invalid format vs nonexistent student
            if not target_str.isdigit() and not target_str.upper().startswith("STU"):
                return jsonify({"ok": False, "error": "Invalid student ID."}), 400
            return jsonify({"ok": False, "error": "Selected student was not found in the database."}), 404

        if not can_access_student(student["id"]):
            return jsonify(
                {
                    "ok": False,
                    "error": "Access denied: you are not authorized to access this student's records.",
                }
            ), 403
        target_identifier = student["student_id"]

    result = answer_academic_question(
        question=question,
        role=role,
        user_id=session.get("user_id"),
        student_record_id=session.get("student_record_id"),
        target_student_id=target_identifier,
    )
    if result.get("ok"):
        linked_stu_id = session.get("student_record_id")
        if target_identifier and target_identifier != "class_summary":
            stu_row = get_student_by_student_id(target_identifier)
            if stu_row is not None:
                linked_stu_id = stu_row["id"]
        save_chatbot_turn(
            session.get("user_id"),
            linked_stu_id if target_identifier != "class_summary" else None,
            result.get("context_label", "Assistant"),
            question,
            result["reply"],
        )
        return jsonify(result), 200

    status_code = result.get("status_code", 400)
    return jsonify(result), status_code


@app.route("/users", methods=["GET", "POST"])
@login_required
@roles_required("admin")
def users_management():
    """Allow Admin to manage hashed Admin, Teacher, Student, and Parent user accounts."""
    students = get_all_students()

    if request.method == "POST":
        action = request.form.get("action", "create_user").strip()

        if action == "link_parent":
            try:
                parent_user_id = int(request.form.get("parent_user_id", ""))
                student_record_id = int(request.form.get("student_record_id", ""))
            except ValueError:
                flash("Invalid parent or student selection.", "danger")
                return _redirect_after_manage_post("users_management")

            if get_student_by_id(student_record_id) is None:
                flash("Selected student record does not exist.", "danger")
                return _redirect_after_manage_post("users_management")

            link_parent_student(parent_user_id, student_record_id)
            flash("Linked parent account to student record.", "success")
            return _redirect_after_manage_post("users_management")

        if action == "link_teacher":
            try:
                teacher_user_id = int(request.form.get("teacher_user_id", ""))
                student_record_id = int(request.form.get("student_record_id", ""))
            except ValueError:
                flash("Invalid teacher or student selection.", "danger")
                return _redirect_after_manage_post("users_management")

            if get_student_by_id(student_record_id) is None:
                flash("Selected student record does not exist.", "danger")
                return _redirect_after_manage_post("users_management")

            link_teacher_student(teacher_user_id, student_record_id)
            flash("Authorized teacher to manage selected student record.", "success")
            return _redirect_after_manage_post("users_management")

        if action == "link_teacher_subject":
            try:
                teacher_user_id = int(request.form.get("teacher_user_id", ""))
                subject_id = int(request.form.get("subject_id", ""))
            except ValueError:
                flash("Invalid teacher or subject selection.", "danger")
                return _redirect_after_manage_post("users_management")

            link_teacher_subject(teacher_user_id, subject_id)
            flash("Assigned subject to teacher account.", "success")
            return _redirect_after_manage_post("users_management")

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        role = request.form.get("role", "").strip().lower()
        email = request.form.get("email", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        department = request.form.get("department", "Computer Science").strip()
        raw_linked_id = request.form.get("student_record_id", "").strip()

        if not username or len(password) < 6:
            flash("Username is required and password must be at least 6 characters.", "danger")
            return _redirect_after_manage_post("users_management")

        if role not in ("admin", "teacher", "student", "parent"):
            flash("Role must be Admin, Teacher, Student, or Parent.", "danger")
            return _redirect_after_manage_post("users_management")

        if email:
            if "@" not in email:
                flash("Please enter a valid email address.", "danger")
                return _redirect_after_manage_post("users_management")
            if get_user_by_email(email) is not None:
                flash(f"Email '{email}' is already registered.", "danger")
                return _redirect_after_manage_post("users_management")

        student_record_id = None
        linked_child_id = None
        if role in ("student", "parent"):
            if not raw_linked_id:
                flash(f"Please select a student record to link with this {role} account.", "danger")
                return _redirect_after_manage_post("users_management")
            try:
                parsed_id = int(raw_linked_id)
            except ValueError:
                flash("Invalid student selection.", "danger")
                return _redirect_after_manage_post("users_management")
            linked_stu = get_student_by_id(parsed_id)
            if linked_stu is None:
                flash("Linked student record does not exist.", "danger")
                return _redirect_after_manage_post("users_management")
            if role == "student":
                student_record_id = parsed_id
                if not full_name:
                    full_name = linked_stu["student_name"]
            else:
                linked_child_id = parsed_id

        try:
            new_uid = create_user(
                username,
                password,
                role,
                student_record_id,
                email=email or None,
                full_name=full_name,
                department=department,
            )
            if role == "parent" and linked_child_id is not None:
                link_parent_student(new_uid, linked_child_id)
            flash(f"User '{username}' ({role}) created with a securely hashed password.", "success")
        except sqlite3.IntegrityError:
            flash(f"Username '{username}' or email already exists.", "danger")

        return _redirect_after_manage_post("users_management")

    users = get_all_users()
    parent_links = get_parent_links_map()
    teacher_links = get_teacher_links_map()
    teacher_subject_links = get_teacher_subject_links_map()
    all_subjects = get_all_subjects()
    return render_template(
        "users.html",
        page_title="User Accounts",
        users=users,
        students=students,
        parent_links=parent_links,
        teacher_links=teacher_links,
        teacher_subject_links=teacher_subject_links,
        all_subjects=all_subjects,
    )


def _resolve_authorized_student_for_simulator(student_identifier):
    """
    Resolve a student by unique student_id (e.g., STU101) or numeric record id
    and verify server-side authorization. Returns (student_row, error_response_tuple).
    """
    raw = str(student_identifier or "").strip()
    if not raw:
        return None, (jsonify({"ok": False, "error": "Missing student ID."}), 400)

    student = get_student_by_student_id(raw)
    if student is None and raw.isdigit():
        student = get_student_by_id(int(raw))

    if student is None:
        return None, (jsonify({"ok": False, "error": "Student record not found."}), 404)

    if not can_access_student(student["id"]):
        return None, (
            jsonify(
                {
                    "ok": False,
                    "error": "Access denied: you are not authorized to simulate this student's data.",
                }
            ),
            403,
        )

    return student, None


def _render_simulator(template_name="simulator.html"):
    """Shared interactive What-If Performance Simulator renderer."""
    role = session.get("role")
    user_id = session.get("user_id")
    students = sorted(
        resolve_permitted_students(role, user_id, session.get("student_record_id")),
        key=lambda s: s["student_id"],
    )

    if not students:
        flash("No student academic record is available for simulation.", "warning")
        return render_template(
            template_name,
            page_title="What-If Performance Simulator",
            students=[],
            selected_student=None,
            initial_simulation=None,
        )

    requested_id = request.args.get("student_id", "").strip()
    if requested_id:
        candidate = get_student_by_student_id(requested_id)
        if candidate is None and requested_id.isdigit():
            candidate = get_student_by_id(int(requested_id))
        if candidate is None:
            flash("Selected student was not found.", "warning")
            selected_student = students[0]
        elif not can_access_student(candidate["id"]):
            abort(403)
        else:
            selected_student = candidate
    else:
        selected_student = students[0]

    subject_summary = get_student_subject_summary(selected_student["id"])
    initial_simulation = run_simulation(selected_student, subject_summary=subject_summary)

    return render_template(
        template_name,
        page_title="What-If Performance Simulator",
        students=students,
        selected_student=selected_student,
        initial_simulation=initial_simulation,
    )


@app.route("/simulator")
@login_required
def simulator_page():
    """Render the interactive What-If Performance Simulator page."""
    return _render_simulator("simulator.html")


@app.route("/api/simulator/student/<student_id>", methods=["GET"])
@login_required
def simulator_student_api(student_id):
    """Return actual baseline academic metrics and baseline prediction for an authorized student."""
    student, err_resp = _resolve_authorized_student_for_simulator(student_id)
    if err_resp is not None:
        return err_resp

    subject_summary = get_student_subject_summary(student["id"])
    sim_result = run_simulation(student, subject_summary=subject_summary)
    return jsonify({"ok": True, **sim_result}), 200


@app.route("/api/simulator/predict", methods=["POST"])
@login_required
def simulator_predict_api():
    """Recalculate simulated performance without modifying actual SQLite student records."""
    payload = request.get_json(silent=True) or {}
    student, err_resp = _resolve_authorized_student_for_simulator(payload.get("student_id"))
    if err_resp is not None:
        return err_resp

    cleaned_inputs, err_msg = validate_simulator_inputs(payload)
    if err_msg:
        return jsonify({"ok": False, "error": err_msg}), 400

    subject_summary = get_student_subject_summary(student["id"])
    sim_result = run_simulation(
        student,
        simulated_inputs=cleaned_inputs,
        subject_summary=subject_summary,
    )
    return jsonify({"ok": True, **sim_result}), 200


@app.route("/api/simulator/target", methods=["POST"])
@login_required
def simulator_target_api():
    """Solve required next internal assessment marks to reach a target score."""
    payload = request.get_json(silent=True) or {}
    student, err_resp = _resolve_authorized_student_for_simulator(payload.get("student_id"))
    if err_resp is not None:
        return err_resp

    try:
        target_score = float(payload.get("target_score", ""))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Target score must be a valid number between 0 and 100."}), 400

    if not (0.0 <= target_score <= 100.0):
        return jsonify({"ok": False, "error": "Target score must be between 0 and 100."}), 400

    baseline = extract_student_baseline(student)
    raw_att = payload.get("attendance_percentage", baseline["attendance_percentage"])
    raw_study = payload.get("daily_study_hours", baseline["daily_study_hours"])
    raw_assign = payload.get("assignment_marks", baseline["assignment_marks"])

    cleaned, err_msg = validate_simulator_inputs(
        {
            "attendance_percentage": raw_att,
            "daily_study_hours": raw_study,
            "previous_exam_marks": baseline["previous_exam_marks"],
            "assignment_marks": raw_assign,
        }
    )
    if err_msg:
        return jsonify({"ok": False, "error": err_msg}), 400

    target_result = solve_target_assessment_marks(
        target_score=target_score,
        attendance_percentage=cleaned["attendance_percentage"],
        daily_study_hours=cleaned["daily_study_hours"],
        assignment_marks=cleaned["assignment_marks"],
    )
    return jsonify({"ok": True, "student_id": student["student_id"], **target_result}), 200


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
