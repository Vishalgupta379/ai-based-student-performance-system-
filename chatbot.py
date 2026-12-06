"""
Grounded Academic AI Chatbot Engine for EduPredict.

Combines:
  - Strict role-based authorization & privacy checks
  - Typo-tolerant natural-language intent + entity parsing
  - Real-time mathematical calculations via attendance_calculator, simulator,
    analytics, and the active UCI Linear Regression pipeline
  - Recent per-user conversation memory for follow-up questions
  - Optional external LLM phrasing (OpenAI or Gemini) strictly constrained to
    authorized SQLite snapshots when API keys are configured
"""

import difflib
import json
import logging
import os
import re
import socket
import urllib.error
import urllib.request

from config import get_env_setting

from analytics import evaluate_early_warnings, generate_study_recommendations
from attendance_calculator import (
    build_attendance_scenarios,
    calculate_allowable_absences,
    calculate_projected_attendance,
    calculate_required_classes,
    classify_attendance_status,
)
from database import (
    get_all_students,
    get_bulk_student_exam_histories,
    get_bulk_student_subject_summaries,
    get_chatbot_history_for_user,
    get_latest_predictions_map,
    get_student_by_id,
    get_student_portal_bundle,
    get_students_for_parent,
    get_students_for_teacher,
)
from models.predict import (
    get_active_model_version,
    resolve_current_prediction,
    resolve_current_predictions_map,
)
from simulator import (
    extract_student_baseline,
    run_simulation,
    solve_target_assessment_marks,
)

# Domain vocabulary for fuzzy typo recovery (tokens >= 5 chars)
_DOMAIN_VOCAB = (
    "attendance",
    "assignment",
    "assignments",
    "prediction",
    "predicted",
    "forecast",
    "performance",
    "subject",
    "subjects",
    "recommend",
    "recommendations",
    "recommendation",
    "warning",
    "warnings",
    "progress",
    "history",
    "average",
    "improve",
    "improvement",
    "shortage",
    "classes",
    "lectures",
    "absent",
    "present",
    "summary",
    "schedule",
    "weakest",
    "strongest",
    "simulator",
    "target",
    "compare",
    "marks",
    "grade",
    "grades",
    "study",
    "hours",
)

# High-value phrase corrections applied before tokenization
_PHRASE_CORRECTIONS = (
    (r"\b(next|this|last|upcoming|every|per|all|one|two|three|1|2|3)\s+weak\b", r"\1 week"),
    (r"\bweak\s+(class|classes|lecture|lectures|schedule|plan|attendance)\b", r"week \1"),
    (r"\bweakly\b", "weekly"),
    (r"\b(?:attendence|attandance|atendance|attendnce|attndance|attendanse)\b", "attendance"),
    (r"\b(?:assingment|asignment|assigment|assgnment|asignments|assingments)\b", "assignment"),
    (r"\b(?:predicton|preduction|predct|prediciton|perdiction|predit)\b", "predict"),
    (r"\b(?:subjct|subjet|subejct|subjets|subjcts)\b", "subject"),
    (r"\b(?:perfromance|performace|preformance|perfomance)\b", "performance"),
    (r"\b(?:clases|clss|clas|lecturs)\b", "classes"),
    (r"\b(?:mrks|makrs|scroe)\b", "marks"),
    (r"\b(?:simmulator|simulat)\b", "simulator"),
    (r"\b(?:summry|sumary)\b", "summary"),
)

_NUMBER_WORDS = {
    "zero": 0.0,
    "one": 1.0,
    "two": 2.0,
    "three": 3.0,
    "four": 4.0,
    "five": 5.0,
    "six": 6.0,
    "seven": 7.0,
    "eight": 8.0,
    "nine": 9.0,
    "ten": 10.0,
    "eleven": 11.0,
    "twelve": 12.0,
    "fifteen": 15.0,
    "twenty": 20.0,
}

_SUBJECT_ALIASES = {
    "CS101": ("cs101", "data structures", "data structure", "dsa"),
    "CS102": ("cs102", "database systems", "database", "dbms", "sql"),
    "CS103": ("cs103", "python programming", "python", "coding"),
    "MA101": ("ma101", "discrete mathematics", "discrete math", "mathematics", "maths", "math"),
    "AI101": ("ai101", "machine learning basics", "machine learning", "ml", "ai"),
}


def resolve_permitted_students(role, user_id, student_record_id):
    """Return ONLY the student rows that the authenticated user is permitted to view."""
    if role == "admin":
        return get_all_students()
    if role == "teacher":
        return get_students_for_teacher(user_id)
    if role == "student":
        if not student_record_id:
            return []
        student = get_student_by_id(student_record_id)
        return [student] if student is not None else []
    if role == "parent":
        return get_students_for_parent(user_id)
    return []


def _row_col(row, key, default=None):
    """Safely access a column from sqlite3.Row or dict."""
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return default


def _normalize_academic_query(question):
    """Fix common spelling mistakes and normalize conversational phrasing for intent matching."""
    q = " ".join((question or "").lower().strip().split())
    for pattern, repl in _PHRASE_CORRECTIONS:
        q = re.sub(pattern, repl, q)

    tokens = re.findall(r"[a-z0-9_@.%+-]+|\S", q)
    corrected = []
    for tok in tokens:
        if (
            len(tok) >= 5
            and tok.isalpha()
            and tok not in _DOMAIN_VOCAB
            and tok not in ("their", "there", "these", "those", "about", "which", "would", "should", "could")
        ):
            match = difflib.get_close_matches(tok, _DOMAIN_VOCAB, n=1, cutoff=0.80)
            corrected.append(match[0] if match else tok)
        else:
            corrected.append(tok)
    return " ".join(corrected)


def _build_student_snapshot(student):
    """Build a strictly grounded snapshot dictionary from SQLite and live ML for one student."""
    sid = student["id"]
    active_version = get_active_model_version()
    portal_bundle = get_student_portal_bundle(sid, _row_col(student, "class_name"))
    preds = portal_bundle["predictions"]
    saved_current = next(
        (p for p in preds if (p["model_version"] or "") == active_version),
        None,
    )
    resolved_pred = resolve_current_prediction(student, saved_prediction=saved_current)
    latest_pred = resolved_pred if resolved_pred.get("available") else None
    subject_summary = portal_bundle["subject_summary"]
    exam_history = portal_bundle["exam_history"]
    attendance_trend = portal_bundle["attendance_trend"]
    academic_summary = portal_bundle["academic_summary"]
    assignments = portal_bundle["assignments"]

    warning_info = evaluate_early_warnings(
        student,
        latest_prediction=latest_pred,
        exam_history=exam_history,
        subject_summary=subject_summary,
    )
    rec_info = generate_study_recommendations(
        student,
        latest_prediction=latest_pred,
        subject_summary=subject_summary,
        exam_history=exam_history,
    )

    att_sum = academic_summary["attendance"]
    attended = int(att_sum.get("attended") or att_sum.get("classes_attended") or 0)
    total = int(att_sum.get("conducted") or att_sum.get("total_classes") or 0)
    scenarios = []
    if total > 0:
        scenarios, _ = build_attendance_scenarios(attended, total, 75.0, upcoming_window=5)

    return {
        "student": dict(student),
        "latest_prediction": dict(latest_pred) if latest_pred else None,
        "subject_summary": [dict(r) for r in subject_summary],
        "gpa_summary": _compute_gpa_summary([dict(r) for r in subject_summary], student["previous_exam_marks"]),
        "exam_history": [dict(r) for r in exam_history],
        "attendance_trend": [dict(r) for r in attendance_trend],
        "assignments": [dict(r) for r in assignments],
        "assignment_stats": academic_summary["assignment_stats"],
        "attendance_summary": att_sum,
        "attendance_scenarios": scenarios,
        "warning_info": warning_info,
        "recommendations_info": rec_info,
    }


def _pct_to_gpa_4(pct):
    """Convert percentage score (0-100) to standard 4.0 GPA points and letter grade."""
    p = float(pct)
    if p >= 93:
        return 4.0, "A"
    if p >= 90:
        return 3.7, "A-"
    if p >= 87:
        return 3.3, "B+"
    if p >= 83:
        return 3.0, "B"
    if p >= 80:
        return 2.7, "B-"
    if p >= 77:
        return 2.3, "C+"
    if p >= 73:
        return 2.0, "C"
    if p >= 70:
        return 1.7, "C-"
    if p >= 67:
        return 1.3, "D+"
    if p >= 60:
        return 1.0, "D"
    return 0.0, "F"


def _compute_gpa_summary(subjects, fallback_exam_avg=0.0):
    """Compute estimated 4.0-scale GPA and 10.0-scale CGPA from recorded subject averages."""
    if not subjects:
        avg_pct = float(fallback_exam_avg or 0.0)
        gpa4, letter = _pct_to_gpa_4(avg_pct)
        return {
            "gpa_4_scale": gpa4,
            "cgpa_10_scale": round(avg_pct / 9.5 if avg_pct else 0.0, 2),
            "overall_percentage": round(avg_pct, 1),
            "overall_letter": letter,
            "subjects": [],
        }

    sub_rows = []
    for s in subjects:
        pct = float(s.get("avg_percentage") or 0.0)
        gp4, letter = _pct_to_gpa_4(pct)
        sub_rows.append(
            {
                "subject_code": s.get("subject_code"),
                "subject_name": s.get("subject_name"),
                "avg_percentage": round(pct, 1),
                "gpa_4": gp4,
                "grade": letter,
            }
        )
    overall_gpa4 = round(sum(r["gpa_4"] for r in sub_rows) / len(sub_rows), 2)
    overall_pct = round(sum(r["avg_percentage"] for r in sub_rows) / len(sub_rows), 1)
    _, overall_letter = _pct_to_gpa_4(overall_pct)
    return {
        "gpa_4_scale": overall_gpa4,
        "cgpa_10_scale": min(10.0, round(overall_pct / 9.5, 2)),
        "overall_percentage": overall_pct,
        "overall_letter": overall_letter,
        "subjects": sub_rows,
    }


def _build_class_summary_snapshot(permitted_students):
    """Build an aggregate class summary across the permitted cohort using bulk queries."""
    student_ids = [s["id"] for s in permitted_students]
    saved_current = get_latest_predictions_map(model_version=get_active_model_version())
    latest_preds = resolve_current_predictions_map(
        permitted_students,
        saved_current_map=saved_current,
    )
    bulk_subjects = get_bulk_student_subject_summaries(student_ids)
    bulk_exams = get_bulk_student_exam_histories(student_ids)
    total = len(permitted_students)

    avg_exam = round(sum(float(s["previous_exam_marks"]) for s in permitted_students) / total, 1)
    avg_assign = round(sum(float(s["assignment_marks"]) for s in permitted_students) / total, 1)
    avg_att = round(sum(float(s["attendance_percentage"]) for s in permitted_students) / total, 1)
    avg_study = round(sum(float(s["study_hours_per_week"]) for s in permitted_students) / total, 1)

    at_risk_students = []
    needs_support_students = []
    low_attendance_students = []
    ranked_students = []
    subject_buckets = {}
    exam_buckets = {}

    for s in permitted_students:
        sid = s["id"]
        pred = latest_preds.get(sid)
        subj_summary = bulk_subjects.get(sid, [])
        exam_hist = bulk_exams.get(sid, [])
        warn = evaluate_early_warnings(
            s,
            latest_prediction=pred,
            exam_history=exam_hist,
            subject_summary=subj_summary,
        )
        pred_score = float(pred["predicted_final_marks"]) if pred else float(s["previous_exam_marks"])
        ranked_students.append(
            {
                "student_id": s["student_id"],
                "student_name": s["student_name"],
                "exam_marks": float(s["previous_exam_marks"]),
                "attendance_percentage": float(s["attendance_percentage"]),
                "assignment_marks": float(s["assignment_marks"]),
                "predicted_final_marks": pred_score,
                "risk_level": warn["risk_level"],
            }
        )
        if float(s["attendance_percentage"]) < 75.0:
            low_attendance_students.append(
                f"{s['student_name']} ({s['student_id']}: {s['attendance_percentage']}%)"
            )
        if warn["risk_level"] != "On Track":
            at_risk_students.append(
                {
                    "student_id": s["student_id"],
                    "student_name": s["student_name"],
                    "class_name": s["class_name"],
                    "risk_level": warn["risk_level"],
                    "reasons": [w["title"] for w in warn["warnings"]],
                }
            )
        if (pred and pred["performance_status"] == "Needs Support") or warn["risk_level"] == "High Risk":
            needs_support_students.append(
                f"{s['student_name']} ({s['student_id']} - {warn['risk_level']})"
            )

        for sub in subj_summary:
            key = (sub["subject_code"], sub["subject_name"])
            subject_buckets.setdefault(key, []).append(float(sub["avg_percentage"]))

        for ex in exam_hist:
            key = (ex["exam_order"], ex["exam_name"])
            exam_buckets.setdefault(key, []).append(float(ex["avg_percentage"]))

    ranked_students.sort(key=lambda r: r["predicted_final_marks"], reverse=True)

    subject_averages = [
        {
            "subject_code": code,
            "subject_name": name,
            "class_avg": round(sum(vals) / len(vals), 1),
        }
        for (code, name), vals in subject_buckets.items()
    ]
    subject_averages.sort(key=lambda r: r["class_avg"])

    exam_averages = [
        {
            "exam_name": name,
            "class_avg": round(sum(vals) / len(vals), 1),
        }
        for (_order, name), vals in sorted(exam_buckets.items())
    ]

    return {
        "total_students": total,
        "avg_exam_marks": avg_exam,
        "avg_assignment_marks": avg_assign,
        "avg_attendance": avg_att,
        "avg_study_hours": avg_study,
        "at_risk_count": len(at_risk_students),
        "at_risk_students": at_risk_students,
        "needs_support_students": needs_support_students,
        "low_attendance_students": low_attendance_students,
        "ranked_students": ranked_students,
        "subject_averages_lowest_first": subject_averages,
        "exam_averages": exam_averages,
    }


def _generate_class_summary_reply(question, class_snapshot):
    """Answer class-level aggregate and multi-part questions dynamically across permitted students."""
    q = _normalize_academic_query(question)
    total = class_snapshot["total_students"]
    subjects = class_snapshot["subject_averages_lowest_first"]
    at_risk = class_snapshot["at_risk_students"]
    needs_support = class_snapshot["needs_support_students"]
    low_att = class_snapshot.get("low_attendance_students", [])
    ranked = class_snapshot.get("ranked_students", [])
    exams = class_snapshot["exam_averages"]

    sections = []

    if any(k in q for k in ["top", "highest", "best student", "rank", "leading"]):
        if ranked:
            top = ranked[0]
            bottom = ranked[-1]
            sections.append(
                f"Top performer in this cohort ({total} students): {top['student_name']} ({top['student_id']}) "
                f"with predicted score {top['predicted_final_marks']}/100 (Exam Avg {top['exam_marks']}%, Attendance {top['attendance_percentage']}%). "
                f"Lowest predicted student: {bottom['student_name']} ({bottom['student_id']}) at {bottom['predicted_final_marks']}/100."
            )

    if any(k in q for k in ["subject", "lowest", "weakest", "hardest", "improve", "curriculum"]):
        if not subjects:
            sections.append(f"No subject-level marks are recorded across these {total} students yet.")
        else:
            ranked_sub = ", ".join(
                f"{s['subject_name']} ({s['subject_code']}): {s['class_avg']}%"
                for s in subjects
            )
            lowest = subjects[0]
            highest = subjects[-1]
            sections.append(
                f"Subject Performance ({total} students): Lowest class average is {lowest['subject_name']} "
                f"({lowest['subject_code']}) at {lowest['class_avg']}%, while highest is "
                f"{highest['subject_name']} ({highest['class_avg']}%). Full ranking (lowest to highest): {ranked_sub}."
            )

    if any(k in q for k in ["risk", "support", "warning", "flag", "struggling", "need", "attention"]):
        if not at_risk:
            sections.append(f"Risk Status: 0 of {total} students are currently flagged as at risk.")
        else:
            details = "; ".join(
                f"{s['student_name']} ({s['student_id']}, {s['risk_level']}: {', '.join(s['reasons'])})"
                for s in at_risk
            )
            support_str = ", ".join(needs_support) if needs_support else "None"
            sections.append(
                f"Early Warnings: {class_snapshot['at_risk_count']} of {total} students are flagged as at risk: {details}. "
                f"Priority support needed: {support_str}."
            )

    if any(k in q for k in ["how many student", "total student", "in the database", "count", "cohort size"]):
        sections.append(
            f"Cohort Scope: {total} student records. "
            f"Averages: Exam Marks = {class_snapshot['avg_exam_marks']}%, "
            f"Assignments = {class_snapshot['avg_assignment_marks']}%, "
            f"Attendance = {class_snapshot['avg_attendance']}%, "
            f"Study Time = {class_snapshot['avg_study_hours']} hrs/week."
        )

    if any(k in q for k in ["attendance", "absent", "shortage", "below 75"]):
        below_txt = ", ".join(low_att) if low_att else "None (all students are >= 75%)"
        sections.append(
            f"Attendance Summary ({total} students): Class average is {class_snapshot['avg_attendance']}%. "
            f"Below 75% threshold: {below_txt}."
        )

    if any(k in q for k in ["exam", "trend", "change", "progress", "marks", "average", "predict", "score"]):
        trend_str = (
            " -> ".join(f"{e['exam_name']}: {e['class_avg']}%" for e in exams)
            if exams
            else "No multi-exam records yet"
        )
        sections.append(
            f"Marks & Exam Progression ({total} students): Exam Avg = {class_snapshot['avg_exam_marks']}%, "
            f"Assignment Avg = {class_snapshot['avg_assignment_marks']}%. Exam trend: {trend_str}."
        )

    if sections:
        return "\n".join(sections)

    weakest_sub = (
        f"{subjects[0]['subject_name']} ({subjects[0]['class_avg']}%)"
        if subjects
        else "N/A"
    )
    flagged_names = (
        ", ".join(f"{s['student_name']} ({s['student_id']})" for s in at_risk)
        if at_risk
        else "None"
    )
    return (
        f"Class Summary ({total} students): Exam Avg {class_snapshot['avg_exam_marks']}%, "
        f"Assignment Avg {class_snapshot['avg_assignment_marks']}%, Attendance Avg {class_snapshot['avg_attendance']}%, "
        f"Lowest Subject Avg: {weakest_sub}. At-risk students ({class_snapshot['at_risk_count']}): {flagged_names}."
    )


def _check_unauthorized_student_mention(question, role, permitted_students):
    """
    Prevent students, parents, and teachers from querying another student
    outside their permitted list by student ID, name, or global phrasing.
    """
    if role == "admin":
        return None

    permitted_ids = {s["id"] for s in permitted_students}
    permitted_codes = {s["student_id"].upper() for s in permitted_students}
    mentioned_codes = re.findall(r"\bSTU\d+\b", question.upper())
    for code in mentioned_codes:
        if code not in permitted_codes:
            return (
                f"Access restricted: you are not authorized to access academic records for {code}."
            )

    lower_q = question.lower()
    for other in get_all_students():
        if other["id"] not in permitted_ids:
            full_name = other["student_name"].lower()
            first_name = full_name.split()[0]
            if full_name in lower_q or (len(first_name) >= 3 and re.search(rf"\b{re.escape(first_name)}\b", lower_q)):
                return (
                    "Access restricted: you are not authorized to access that student's academic records."
                )

    if role in ("student", "parent") and any(
        phrase in lower_q
        for phrase in ["other student", "other students", "classmates", "everyone else", "all students' marks"]
    ):
        return (
            "Privacy protection: I can only access your permitted academic records "
            "and cannot share other students' personal marks or attendance."
        )
    return None


def _parse_number_or_word(text, pattern):
    """Extract a numeric value (digits or number words) matching a regex capture group."""
    match = re.search(pattern, text.lower())
    if not match:
        return None
    token = match.group(1).strip()
    if token in _NUMBER_WORDS:
        return _NUMBER_WORDS[token]
    try:
        return float(token)
    except ValueError:
        return None


def _is_attendance_query(q):
    """Return True if the normalized question is about attendance, classes, or absence/presence."""
    att_terms = (
        "attendance",
        "absent",
        "absence",
        "present",
        "miss ",
        "missed",
        "missing",
        "skip",
        "bunk",
        "shortage",
        "attend ",
        "attending",
        "classes",
        "class ",
        "lecture",
        "lectures",
    )
    if "class summary" in q or "class average" in q or "class avg" in q:
        return "attendance" in q
    return any(term in q for term in att_terms)


def _answer_attendance_question(norm_q, snapshot):
    """Compute exact attendance status, required classes, allowable misses, and what-if projections."""
    stu = snapshot["student"]
    name = stu["student_name"]
    sid = stu["student_id"]
    att_sum = snapshot.get("attendance_summary") or {}
    att_trend = snapshot.get("attendance_trend") or []
    baseline = extract_student_baseline(stu)

    attended = int(att_sum.get("attended") or att_sum.get("classes_attended") or 0)
    total = int(att_sum.get("conducted") or att_sum.get("total_classes") or 0)
    current_pct = (
        float(att_sum.get("official_percentage"))
        if att_sum.get("has_records") and total > 0
        else float(stu["attendance_percentage"])
    )

    if total <= 0:
        # Fallback if no monthly counts exist yet
        total = 100
        attended = int(round(current_pct))

    # Derive typical weekly class count from monthly logs (e.g., ~20 classes/month => 5 classes/week)
    if att_trend:
        avg_monthly_classes = sum(int(r.get("total_classes") or 0) for r in att_trend) / len(att_trend)
        classes_per_week = max(1, int(round(avg_monthly_classes / 4.0)))
    else:
        classes_per_week = 5

    # 1. Target attendance percentage (e.g., "reach 90%", "increase attendance to 90%")
    is_target_pct = (
        ("attendance" in norm_q or "classes" in norm_q)
        and any(k in norm_q for k in ("to ", "reach", "target", "increase", "get ", "achieve"))
        and re.search(r"(?:to|reach|target|at|of)\s+(\d+(?:\.\d+)?)\s*%", norm_q) is not None
    ) or (
        "attendance" in norm_q
        and re.search(r"(?:what if|what happens|increase|improve.*to|reach)\s+.*?(\d+(?:\.\d+)?)\s*%?", norm_q) is not None
        and not any(w in norm_q for w in ("week", "weeks", "class", "classes", "lecture", "lectures", "miss", "skip", "bunk"))
    )
    if is_target_pct:
        target_att = _parse_number_or_word(norm_q, r"(?:to|at|reach)\s+(\d+(?:\.\d+)?)\s*%?")
        if target_att is not None and 0.0 < target_att <= 100.0:
            needed, achieved, impossible_100 = calculate_required_classes(attended, total, target_att)
            sim_inputs = dict(baseline)
            sim_inputs["attendance_percentage"] = target_att
            sim = run_simulation(stu, simulated_inputs=sim_inputs)
            sign = "+" if sim["difference"] >= 0 else ""

            if impossible_100:
                req_note = "100% attendance is unreachable once any class has been missed."
            elif achieved:
                req_note = f"You are already at {current_pct}% (at or above {target_att:g}%)."
            else:
                req_note = (
                    f"From your current {attended}/{total} ({current_pct}%), you need to attend "
                    f"{needed} consecutive classes without missing any to reach {target_att:g}%."
                )

            return (
                f"Attendance & Score Target for {name} ({sid}):\n"
                f"- {req_note}\n"
                f"- What-If ML Impact ({sim['prediction_label']}): If attendance becomes {target_att:g}% "
                f"(keeping study at {baseline['daily_study_hours']} hrs/day, exam at {baseline['previous_exam_marks']}%, "
                f"assignments at {baseline['assignment_marks']}%), predicted final marks change from "
                f"{sim['current_prediction']}/100 to {sim['simulated_prediction']}/100 ({sign}{sim['difference']} marks)."
            )

    # 2. Hypothetical class attendance/absence projection
    #    Matches: "what will be my attendance if i attend all next week class", "if i miss 3 classes", etc.
    is_projection = any(
        k in norm_q
        for k in (
            "what will",
            "what would",
            "what happens",
            "what if",
            "if i",
            "suppose",
            "next week",
            "next ",
            "upcoming",
            "all ",
            "miss ",
            "skip ",
            "bunk ",
            "absent",
        )
    ) and any(k in norm_q for k in ("class", "classes", "lecture", "lectures", "week", "weeks", "miss", "skip", "bunk", "attend"))

    if is_projection:
        explicit_miss = _parse_number_or_word(
            norm_q,
            r"(?:miss|missed|skip|skipped|bunk|bunked|absent(?:\s+for)?)\s+(\d+|zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|fifteen|twenty)\b",
        )
        explicit_attend = _parse_number_or_word(
            norm_q,
            r"(?:attend|attending|join|go\s+to|next)\s+(?:all\s+)?(\d+|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|fifteen|twenty)\s+(?:more\s+|upcoming\s+)?(?:class|classes|lecture|lectures)",
        )
        explicit_weeks = _parse_number_or_word(
            norm_q,
            r"(\d+|one|two|three|four)\s+weeks?",
        )

        # Distinguish missing vs attending all upcoming classes
        if explicit_miss is not None:
            f_miss = max(0, int(explicit_miss))
            f_att = 0
            action_desc = f"miss the next {f_miss} class(es)"
        elif explicit_attend is not None:
            f_att = max(1, int(explicit_attend))
            f_miss = 0
            action_desc = f"attend all of the next {f_att} class(es)"
        elif explicit_weeks is not None or "week" in norm_q or "all" in norm_q:
            num_weeks = int(explicit_weeks) if explicit_weeks else 1
            f_att = max(1, num_weeks * classes_per_week)
            f_miss = 0
            week_label = "next week" if num_weeks == 1 else f"the next {num_weeks} weeks"
            action_desc = f"attend all ~{f_att} classes in {week_label} (based on ~{classes_per_week} classes/week)"
        else:
            f_att = classes_per_week
            f_miss = 0
            action_desc = f"attend all {f_att} upcoming classes (~1 week)"

        proj = calculate_projected_attendance(attended, total, f_att, f_miss)
        proj_pct = proj["projected_percentage"]
        delta = round(proj_pct - current_pct, 2)
        delta_str = f"+{delta}%" if delta >= 0 else f"{delta}%"
        st_label, _, _ = classify_attendance_status(proj_pct, 75.0)
        allow_after = calculate_allowable_absences(proj["projected_attended"], proj["projected_total"], 75.0)

        sim_inputs = dict(baseline)
        sim_inputs["attendance_percentage"] = proj_pct
        sim = run_simulation(stu, simulated_inputs=sim_inputs)
        sim_diff = round(sim["simulated_prediction"] - sim["current_prediction"], 2)
        sim_sign = "+" if sim_diff >= 0 else ""

        lines = [
            f"Attendance Projection for {name} ({sid}):",
            f"- Current attendance: {current_pct}% ({attended}/{total} classes attended).",
            f"- If you {action_desc} -> {proj['projected_attended']}/{proj['projected_total']} = {proj_pct}% ({delta_str}, Status: {st_label} vs 75% minimum).",
        ]
        if f_miss == 0 and f_att == classes_per_week:
            proj_2w = calculate_projected_attendance(attended, total, classes_per_week * 2, 0)
            lines.append(
                f"- For comparison, attending 2 full weeks ({classes_per_week * 2} classes) brings it to "
                f"{proj_2w['projected_percentage']}% ({proj_2w['projected_attended']}/{proj_2w['projected_total']})."
            )
        if proj_pct >= 75.0:
            lines.append(f"- After that, you could miss up to {allow_after} class(es) and stay >= 75%.")
        else:
            needed_after, _, _ = calculate_required_classes(proj["projected_attended"], proj["projected_total"], 75.0)
            lines.append(f"- You would still need {needed_after} more consecutive classes to reach 75%.")
        lines.append(
            f"- ML Predicted Score Impact: {sim['current_prediction']}/100 -> {sim['simulated_prediction']}/100 ({sim_sign}{sim_diff} marks)."
        )
        return "\n".join(lines)

    # 3. General attendance inquiry (allowable misses, shortage needed, monthly trend)
    needed_75, achieved_75, _ = calculate_required_classes(attended, total, 75.0)
    allow_75 = calculate_allowable_absences(attended, total, 75.0)
    trend_str = (
        " -> ".join(f"{r['month_label']} {r['attendance_percentage']}%" for r in att_trend)
        if att_trend
        else "No monthly logs recorded yet"
    )
    if achieved_75:
        status_note = (
            f"You are above the 75% benchmark and can safely miss up to {allow_75} upcoming class(es) while staying >= 75%."
        )
    else:
        status_note = (
            f"You are currently below the 75% benchmark and need to attend {needed_75} consecutive class(es) without absences to reach 75%."
        )
    return (
        f"Attendance Status for {name} ({sid}): {current_pct}% ({attended}/{total} classes).\n"
        f"- Monthly Trend: {trend_str}.\n"
        f"- {status_note}"
    )


def _handle_simulator_chatbot_question(norm_q, snapshot):
    """Handle What-If ML simulation and target-score questions."""
    stu = snapshot["student"]
    name = stu["student_name"]
    sid = stu["student_id"]
    baseline = extract_student_baseline(stu)

    is_what_if_study = any(k in norm_q for k in ("what if", "what happens", "what will", "suppose", "if i")) and any(
        k in norm_q for k in ("study", "hour", "hours", "hrs", "daily")
    )
    if is_what_if_study:
        hours_val = _parse_number_or_word(
            norm_q,
            r"(\d+(?:\.\d+)?|zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)\s*(?:hrs?|hours?)",
        )
        if hours_val is not None and 0.0 <= hours_val <= 84.0:
            is_weekly = "week" in norm_q or hours_val > 12.0
            daily_hrs = round(hours_val / 7.0, 2) if is_weekly else round(hours_val, 2)
            weekly_hrs = round(hours_val, 2) if is_weekly else round(hours_val * 7.0, 2)
            daily_hrs = min(12.0, daily_hrs)
            sim_inputs = dict(baseline)
            sim_inputs["daily_study_hours"] = daily_hrs
            sim_inputs["study_hours_per_week"] = weekly_hrs
            sim = run_simulation(stu, simulated_inputs=sim_inputs)
            sign = "+" if sim["difference"] >= 0 else ""
            return (
                f"What-If Study Simulation for {name} ({sid}) [{sim['prediction_label']}]: "
                f"Changing study time to {daily_hrs} hrs/day ({weekly_hrs} hrs/week) moves your predicted final score "
                f"from {sim['current_prediction']}/100 to {sim['simulated_prediction']}/100 ({sign}{sim['difference']} marks)."
            )

    is_what_if_exam_or_assign = any(
        k in norm_q for k in ("what if", "what happens", "what will", "suppose", "if i")
    ) and any(k in norm_q for k in ("exam", "assignment", "assignments"))
    if is_what_if_exam_or_assign:
        val = _parse_number_or_word(norm_q, r"(?:to|at|get|score|become|are)\s+(\d+(?:\.\d+)?)\s*%?")
        if val is not None and 0.0 <= val <= 100.0:
            sim_inputs = dict(baseline)
            if "assignment" in norm_q:
                sim_inputs["assignment_marks"] = val
                changed_label = f"assignment average from {baseline['assignment_marks']}% to {val:g}%"
            else:
                sim_inputs["previous_exam_marks"] = val
                changed_label = f"exam average from {baseline['previous_exam_marks']}% to {val:g}%"
            sim = run_simulation(stu, simulated_inputs=sim_inputs)
            sign = "+" if sim["difference"] >= 0 else ""
            return (
                f"What-If Marks Simulation for {name} ({sid}) [{sim['prediction_label']}]: "
                f"If {changed_label} (other metrics constant), predicted final marks change from "
                f"{sim['current_prediction']}/100 to {sim['simulated_prediction']}/100 ({sign}{sim['difference']} marks)."
            )

    is_target_query = any(
        k in norm_q
        for k in (
            "to reach",
            "reach ",
            "target",
            "what marks do i need",
            "marks needed",
            "score needed",
            "improve my predicted score",
            "how to score",
        )
    ) and not _is_attendance_query(norm_q)
    if is_target_query:
        target_score = _parse_number_or_word(
            norm_q, r"(?:to\s+reach|reach|score|target(?:\s+of)?|to)\s+(\d+(?:\.\d+)?)\b"
        )
        if target_score is not None and 0.0 <= target_score <= 100.0:
            course_hint = stu.get("course") or stu.get("class_name") or ""
            res = solve_target_assessment_marks(
                target_score=target_score,
                attendance_percentage=baseline["attendance_percentage"],
                daily_study_hours=baseline["daily_study_hours"],
                assignment_marks=baseline["assignment_marks"],
                course_domain=course_hint,
            )
            current_sim = run_simulation(stu)
            return (
                f"Target Simulation for {name} ({sid}) [{res['prediction_label']}]: "
                f"Current predicted score is {current_sim['current_prediction']}/100. {res['message']}"
            )

    return None


def _find_mentioned_subjects(norm_q, subjects):
    """Return subject rows explicitly referenced by code, full name, or natural keyword."""
    matched = []
    for sub in subjects:
        code = (sub.get("subject_code") or "").upper()
        sub_name = (sub.get("subject_name") or "").lower()
        aliases = _SUBJECT_ALIASES.get(code, (code.lower(), sub_name))
        if any(re.search(rf"\b{re.escape(alias)}\b", norm_q) for alias in aliases):
            matched.append(sub)
    return matched


def _answer_assignments_question(snapshot):
    """Build a dynamic answer summarizing assignments, pending deadlines, and scores."""
    stu = snapshot["student"]
    name = stu["student_name"]
    sid = stu["student_id"]
    assignments = snapshot.get("assignments") or []
    stats = snapshot.get("assignment_stats") or {}

    if not assignments:
        return (
            f"Assignments for {name} ({sid}): No individual assignment items are recorded yet. "
            f"Overall assignment average is {stu['assignment_marks']}%."
        )

    pending = [a for a in assignments if a.get("status") == "Pending"]
    submitted = [a for a in assignments if a.get("status") == "Submitted"]
    graded = [a for a in assignments if a.get("status") == "Graded"]

    lines = [
        f"Assignment Summary for {name} ({sid}): "
        f"{stats.get('total', len(assignments))} total ({len(graded)} graded, {len(submitted)} submitted, {len(pending)} pending), "
        f"graded average: {stu['assignment_marks']}%."
    ]
    if pending:
        pending_txt = "; ".join(
            f"{a['title']} ({a.get('subject_code', '')}, due {a.get('due_date', 'TBD')})"
            for a in pending
        )
        lines.append(f"- Pending to submit: {pending_txt}.")
    if graded:
        graded_txt = "; ".join(
            f"{a['title']} ({a.get('subject_code', '')}: {a['marks_obtained']}/{a['max_marks']})"
            for a in graded[:4]
        )
        lines.append(f"- Recent graded scores: {graded_txt}.")
    return "\n".join(lines)


def _enrich_followup_with_history(norm_q, history):
    """Carry over topic context from the previous user turn for short conversational follow-ups."""
    words = norm_q.split()
    has_standalone_topic = (
        _is_attendance_query(norm_q)
        or any(k in norm_q for k in ("subject", "exam", "mark", "marks", "score", "risk", "warning", "study", "predict", "assignment"))
    )
    if has_standalone_topic or not history or len(words) > 8:
        return norm_q

    last_user_q = _normalize_academic_query(history[-1].get("question", ""))
    if _is_attendance_query(last_user_q) and re.search(r"\b(\d+|week|weeks|miss|attend|more)\b", norm_q):
        return f"attendance what if {norm_q}"
    if any(k in last_user_q for k in ("study", "hours")) and re.search(r"\b(\d+|hours?|hrs?)\b", norm_q):
        return f"what if study {norm_q}"
    return norm_q


def _generate_grounded_reply(question, snapshot, history=None):
    """Analyze question intents (typo-tolerant, multi-intent) and compose a live grounded answer."""
    stu = snapshot["student"]
    pred = snapshot["latest_prediction"]
    subjects = snapshot["subject_summary"]
    exams = snapshot["exam_history"]
    warn = snapshot["warning_info"]
    recs = snapshot["recommendations_info"]

    raw_norm = _normalize_academic_query(question)
    norm_q = _enrich_followup_with_history(raw_norm, history)

    name = stu["student_name"]
    sid = stu["student_id"]

    # 1. Pure greeting / help check
    greeting_tokens = {"hi", "hello", "hey", "hii", "hlo", "help", "start"}
    clean_words = set(re.findall(r"[a-z]+", norm_q))
    if clean_words and clean_words.issubset(greeting_tokens | {"there", "ai", "bot", "edupredict", "please", "can", "you"}):
        weak = recs.get("weakest_subject")
        pending_cnt = (snapshot.get("assignment_stats") or {}).get("pending", 0)
        focus_hint = f"Your lowest subject right now is {weak['subject_name']} ({weak['avg_percentage']}%)" if weak else "Your subject averages are available"
        return (
            f"Hello! I'm tracking {name}'s ({sid}) live academic records:\n"
            f"- {focus_hint}, attendance is {stu['attendance_percentage']}%, and you have {pending_cnt} pending assignment(s).\n"
            f"- Try asking specifics like: \"What will my attendance be if I attend all next week's classes?\", "
            f"\"How am I doing in math?\", \"What assignments are pending?\", or \"What happens if I study 3 hours daily?\""
        )

    # 2. Simulator calculation queries (study hours what-if, target score solver)
    sim_reply = _handle_simulator_chatbot_question(norm_q, snapshot)
    if sim_reply is not None:
        return sim_reply

    # 3. Attendance queries (projections, shortages, required classes, allowable misses)
    if _is_attendance_query(norm_q) and not any(
        k in norm_q for k in ("marks", "exam", "assignment", "predict", "subject", "study plan")
    ):
        return _answer_attendance_question(norm_q, snapshot)

    # 4. Multi-intent synthesis across all requested topics
    sections = []

    if _is_attendance_query(norm_q):
        sections.append(_answer_attendance_question(norm_q, snapshot))

    mentioned_subjects = _find_mentioned_subjects(norm_q, subjects)
    if mentioned_subjects:
        sub_lines = []
        assigns = snapshot.get("assignments") or []
        for sub in mentioned_subjects:
            sub_assigns = [a for a in assigns if a.get("subject_code") == sub.get("subject_code")]
            pending_sub = [a["title"] for a in sub_assigns if a.get("status") == "Pending"]
            extra = f" | Pending assignment(s): {', '.join(pending_sub)}" if pending_sub else ""
            sub_lines.append(
                f"{sub['subject_name']} ({sub['subject_code']}): Average {sub['avg_percentage']}% across {sub['exam_count']} exam(s){extra}."
            )
        sections.append("Subject Breakdown:\n- " + "\n- ".join(sub_lines))

    if any(k in norm_q for k in ("assignment", "assignments", "homework", "pending", "due", "submitted", "submit")):
        sections.append(_answer_assignments_question(snapshot))

    if any(k in norm_q for k in ("exam", "trend", "change", "changed", "history", "progress", "midterm")) and not any(
        k in norm_q for k in ("predict", "forecast")
    ):
        if not exams:
            sections.append(
                f"Exam History: No multi-exam history recorded yet (latest exam average: {stu['previous_exam_marks']}%)."
            )
        else:
            journey = " -> ".join(f"{e['exam_name']}: {e['avg_percentage']}%" for e in exams)
            delta = round(float(exams[-1]["avg_percentage"]) - float(exams[0]["avg_percentage"]), 1)
            direction = f"improved by +{delta}%" if delta > 0 else (f"declined by {delta}%" if delta < 0 else "remained unchanged")
            sections.append(
                f"Exam Progression for {name} ({sid}): {journey} ({direction} from {exams[0]['exam_name']} to {exams[-1]['exam_name']})."
            )

    if any(k in norm_q for k in ("risk", "flag", "flagged", "warning", "warnings", "alert", "danger", "safe", "passing", "fail")):
        if not warn["warnings"]:
            sections.append(
                f"Risk Status for {name} ({sid}): '{warn['risk_level']}' (0 early warnings). "
                f"Attendance: {stu['attendance_percentage']}%, Exam Avg: {stu['previous_exam_marks']}%, Study: {stu['study_hours_per_week']} hrs/wk."
            )
        else:
            reasons = "; ".join(f"{w['title']}: {w['message']}" for w in warn["warnings"])
            sections.append(f"Early Warnings for {name} ({sid}) [{warn['risk_level']}]: {reasons}")

    if any(k in norm_q for k in ("weak", "weakest", "strong", "strongest", "worst", "best", "subject", "subjects", "improve")) and not mentioned_subjects:
        if not subjects:
            sections.append(
                f"Subject Analysis: No subject-level exam marks recorded yet (overall exam average: {stu['previous_exam_marks']}%)."
            )
        else:
            weakest = subjects[-1]
            strongest = subjects[0]
            below_75 = [s for s in reversed(subjects) if float(s["avg_percentage"]) < 75.0]
            if below_75:
                weak_list = ", ".join(f"{s['subject_name']} ({s['subject_code']}: {s['avg_percentage']}%)" for s in below_75)
                action = recs["recommendations"][0]["advice"]
                sections.append(
                    f"Subjects to Improve for {name} ({sid}): Priority focus is {weakest['subject_name']} ({weakest['subject_code']}) at {weakest['avg_percentage']}%. "
                    f"Below 75%: {weak_list}. Strongest subject: {strongest['subject_name']} ({strongest['avg_percentage']}%). Recommended step: {action}"
                )
            else:
                sections.append(
                    f"Subject Performance for {name} ({sid}): All recorded subjects average 75%+. "
                    f"Lowest is {weakest['subject_name']} ({weakest['avg_percentage']}%) and strongest is {strongest['subject_name']} ({strongest['avg_percentage']}%)."
                )

    if any(k in norm_q for k in ("gpa", "cgpa", "grade point")):
        gpa_info = snapshot.get("gpa_summary") or _compute_gpa_summary(subjects, stu["previous_exam_marks"])
        if gpa_info["subjects"]:
            sub_breakdown = ", ".join(
                f"{r['subject_name']} ({r['subject_code']}): {r['avg_percentage']}% -> {r['grade']} ({r['gpa_4']}/4.0)"
                for r in gpa_info["subjects"]
            )
            sections.append(
                f"Estimated GPA for {name} ({sid}) [equal-credit average]: "
                f"{gpa_info['gpa_4_scale']}/4.0 (Letter Grade: {gpa_info['overall_letter']}, "
                f"10-point CGPA approx: {gpa_info['cgpa_10_scale']}/10.0 from {gpa_info['overall_percentage']}% overall).\n"
                f"- Subject grades: {sub_breakdown}."
            )
        else:
            sections.append(
                f"Estimated GPA for {name} ({sid}): {gpa_info['gpa_4_scale']}/4.0 ({gpa_info['overall_letter']}, "
                f"approx {gpa_info['cgpa_10_scale']}/10.0 CGPA based on {gpa_info['overall_percentage']}% exam average)."
            )

    is_marks_query = (
        any(k in norm_q for k in ("current mark", "current marks", "my marks", "my score", "show marks", "what are my marks", "grades", "grade"))
        or ("marks" in norm_q and not any(k in norm_q for k in ("book", "books", "refer", "reference", "textbook", "good marks", "get marks", "predict", "forecast", "final")))
    )
    if is_marks_query and not any(
        k in norm_q for k in ("predict", "forecast", "final")
    ):
        subject_parts = (
            ", ".join(f"{s['subject_name']} ({s['subject_code']}): {s['avg_percentage']}%" for s in subjects)
            if subjects
            else "No subject-level entries recorded yet"
        )
        actual_str = (
            f" Actual Final Marks: {stu['actual_final_marks']}/100."
            if stu.get("actual_final_marks") is not None
            else ""
        )
        sections.append(
            f"Current Marks for {name} ({sid}, {stu['class_name']}): "
            f"Exam Avg = {stu['previous_exam_marks']}%, Assignment Avg = {stu['assignment_marks']}%.{actual_str} "
            f"Subjects: {subject_parts}."
        )

    if any(k in norm_q for k in ("study", "weekly", "recommend", "recommendations", "plan", "focus", "prepare", "advice", "tips")):
        top_items = "\n- ".join(
            f"[{r['priority']}] {r['area']}: {r['advice']}"
            for r in recs["recommendations"][:3]
        )
        sections.append(
            f"Study Plan for {name} ({sid}) — Primary Focus: {recs['primary_focus']} "
            f"(Current study time: {stu['study_hours_per_week']} hrs/week):\n- {top_items}"
        )

    if any(k in norm_q for k in ("predict", "predicted", "forecast", "final", "expected", "outcome")):
        if pred:
            actual_note = (
                f" Actual final marks recorded: {stu['actual_final_marks']}/100."
                if stu.get("actual_final_marks") is not None
                else ""
            )
            source_note = (
                f"saved on {pred['predicted_at']}"
                if pred.get("source") == "saved_current"
                else f"calculated live with {pred.get('model_version', 'current model')}"
            )
            sections.append(
                f"AI Prediction for {name} ({sid}) [{pred['model_name']}]: "
                f"{pred['predicted_final_marks']}/100 ({pred['performance_status']}), {source_note}.{actual_note}"
            )
        else:
            sections.append(
                f"No saved prediction exists for {name} ({sid}) yet. Current inputs: Exam {stu['previous_exam_marks']}%, "
                f"Attendance {stu['attendance_percentage']}%, Assignments {stu['assignment_marks']}%."
            )

    if sections:
        return "\n\n".join(sections)

    # 5. Open-ended conversational synthesis (summarizes live profile + actionable next step)
    pred_text = (
        f"{pred['predicted_final_marks']}/100 ({pred['performance_status']})"
        if pred
        else "Pending prediction"
    )
    weak_sub_text = (
        f"{recs['weakest_subject']['subject_name']} ({recs['weakest_subject']['avg_percentage']}%)"
        if recs.get("weakest_subject")
        else "N/A"
    )
    pending_cnt = (snapshot.get("assignment_stats") or {}).get("pending", 0)
    next_tip = recs["recommendations"][0]["advice"] if recs.get("recommendations") else "Stay consistent with daily study."
    return (
        f"Academic Snapshot for {name} ({sid}, {stu['class_name']}):\n"
        f"- Exam Avg: {stu['previous_exam_marks']}% | Assignments: {stu['assignment_marks']}% ({pending_cnt} pending) | Attendance: {stu['attendance_percentage']}%\n"
        f"- Predicted Final Score: {pred_text} | Risk Status: {warn['risk_level']} | Weakest Subject: {weak_sub_text}\n"
        f"- Top Next Step: {next_tip}"
    )


logger = logging.getLogger("edupredict")
_CACHED_GEMINI_MODEL = None


def _discover_gemini_flash_models(api_key):
    """Query Gemini ListModels endpoint to discover active generateContent Flash models."""
    url = f"https://generativelanguage.googleapis.com/v1beta/models?key={api_key}"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, socket.timeout, OSError, TimeoutError, ValueError):
        return []

    discovered = []
    for item in data.get("models", []):
        methods = item.get("supportedGenerationMethods") or []
        raw_name = str(item.get("name") or "")
        if "generateContent" not in methods or not raw_name.startswith("models/"):
            continue
        short = raw_name[len("models/"):]
        lower = short.lower()
        # Prefer standard text/multimodal flash models over tts/image/transcribe/robotics variants
        if "flash" in lower and not any(
            bad in lower for bad in ("tts", "image", "transcribe", "robotics", "computer-use")
        ):
            discovered.append(short)
    return discovered


def _call_openai_grounded(system_prompt, user_content, api_key, history=None):
    messages = [{"role": "system", "content": system_prompt}]
    for h in (history or [])[-4:]:
        q_txt = _row_col(h, "question", "")
        a_txt = _row_col(h, "reply", "")
        if q_txt and a_txt:
            messages.append({"role": "user", "content": q_txt})
            messages.append({"role": "assistant", "content": a_txt})
    messages.append({"role": "user", "content": user_content})

    payload = {
        "model": get_env_setting("OPENAI_MODEL", "gpt-4o-mini"),
        "messages": messages,
        "temperature": 0.7,
        "max_tokens": 900,
    }
    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"].strip()


def _post_gemini_generate_content(model, payload, api_key, timeout_s=12):
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        parts = data["candidates"][0]["content"]["parts"]
        return "".join(str(p.get("text", "")) for p in parts).strip()


def _compact_context_for_llm(snapshot):
    """Build a concise, clean JSON snapshot for fast LLM inference without bloat."""
    if "total_students" in snapshot:
        return snapshot
    stu = snapshot.get("student") or {}
    pred = snapshot.get("latest_prediction") or {}
    return {
        "student": {
            "student_id": stu.get("student_id"),
            "student_name": stu.get("student_name"),
            "class_name": stu.get("class_name"),
            "attendance_percentage": stu.get("attendance_percentage"),
            "previous_exam_marks": stu.get("previous_exam_marks"),
            "assignment_marks": stu.get("assignment_marks"),
            "study_hours_per_week": stu.get("study_hours_per_week"),
        },
        "attendance_summary": snapshot.get("attendance_summary"),
        "gpa_summary": snapshot.get("gpa_summary"),
        "subject_summary": [
            {
                "code": s.get("subject_code"),
                "name": s.get("subject_name"),
                "avg_pct": s.get("avg_percentage"),
            }
            for s in (snapshot.get("subject_summary") or [])
        ],
        "exam_history": [
            {"exam": e.get("exam_name"), "avg_pct": e.get("avg_percentage")}
            for e in (snapshot.get("exam_history") or [])
        ],
        "assignment_stats": snapshot.get("assignment_stats"),
        "pending_assignments": [
            {"title": a.get("title"), "subject": a.get("subject_code"), "due": a.get("due_date")}
            for a in (snapshot.get("assignments") or [])
            if a.get("status") == "Pending"
        ],
        "prediction": (
            {
                "predicted_final_marks": pred.get("predicted_final_marks"),
                "status": pred.get("performance_status"),
                "model": pred.get("model_name"),
            }
            if pred
            else None
        ),
        "risk_level": (snapshot.get("warning_info") or {}).get("risk_level"),
        "warnings": [w.get("title") for w in ((snapshot.get("warning_info") or {}).get("warnings") or [])],
    }


def _call_gemini_grounded(system_prompt, user_content, api_key, history=None):
    """Call Google Gemini generateContent API with multi-turn history and automatic active-model resolution."""
    global _CACHED_GEMINI_MODEL
    configured = get_env_setting("GEMINI_MODEL", "")
    candidate_models = []
    explicit_non_flaky = configured if configured and configured != "gemini-3.8-flash" else ""
    defaults = (
        _CACHED_GEMINI_MODEL,
        explicit_non_flaky,
        "gemini-flash-lite-latest",
        "gemini-3.5-flash-lite",
        "gemini-3.1-flash-lite",
        "gemini-3-flash-preview",
        configured,
        "gemini-3.8-flash",
    )
    for m in defaults:
        if m and m not in candidate_models:
            candidate_models.append(m)

    contents = []
    for h in (history or [])[-4:]:
        q_txt = _row_col(h, "question", "")
        a_txt = _row_col(h, "reply", "")
        if not q_txt or not a_txt:
            continue
        # Skip stale robotic fallback replies so Gemini maintains a natural tone
        if a_txt.startswith(("Academic Snapshot for ", "Current Marks for ", "Gemini AI is temporarily")):
            continue
        contents.append({"role": "user", "parts": [{"text": q_txt}]})
        contents.append({"role": "model", "parts": [{"text": a_txt}]})
    contents.append({"role": "user", "parts": [{"text": user_content}]})

    payload = {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": contents,
        "generationConfig": {"temperature": 0.7, "maxOutputTokens": 900},
    }

    last_exc = None
    tried = set()
    for model in candidate_models:
        tried.add(model)
        timeout_s = 7 if model == "gemini-3.8-flash" else 12
        try:
            text = _post_gemini_generate_content(model, payload, api_key, timeout_s=timeout_s)
            if text:
                _CACHED_GEMINI_MODEL = model
                return text
        except urllib.error.HTTPError as exc:
            last_exc = exc
            logger.warning("Gemini model '%s' returned HTTP %s", model, exc.code)
            continue
        except (urllib.error.URLError, socket.timeout, OSError, TimeoutError, KeyError, IndexError, ValueError) as exc:
            last_exc = exc
            logger.warning("Gemini model '%s' failed (%s)", model, type(exc).__name__)
            continue

    # Dynamic discovery fallback in case static model aliases were retired
    for model in _discover_gemini_flash_models(api_key):
        if model in tried:
            continue
        try:
            text = _post_gemini_generate_content(model, payload, api_key, timeout_s=12)
            if text:
                _CACHED_GEMINI_MODEL = model
                return text
        except (urllib.error.URLError, socket.timeout, OSError, TimeoutError, KeyError, IndexError, ValueError) as exc:
            last_exc = exc
            continue

    if last_exc is not None:
        raise last_exc
    return ""


def _optional_external_llm_polish(question, snapshot, fallback_reply, history=None):
    """
    When GEMINI_API_KEY (or GOOGLE_API_KEY / OPENAI_API_KEY) is configured in environment or .env,
    respond via natural multi-turn conversational AI grounded in authorized SQLite records.
    Otherwise return the dynamic local calculation/grounded reply.
    """
    gemini_key = get_env_setting("GEMINI_API_KEY") or get_env_setting("GOOGLE_API_KEY")
    openai_key = get_env_setting("OPENAI_API_KEY")
    if not gemini_key and not openai_key:
        return fallback_reply, "sqlite-grounded-local"

    system_prompt = (
        "You are EduPredict AI, a warm, intelligent, natural conversational AI assistant and personal academic tutor. "
        "Respond naturally like Gemini/ChatGPT—clear, structured, helpful, and directly answering the user's exact question. "
        "GROUNDING & SCOPE RULES: "
        "(1) You have the authorized SQLite student/cohort JSON context below. Whenever quoting or analyzing this student's "
        "marks, grades, GPA, attendance, assignments, warnings, or ML predictions, use ONLY the exact values from that JSON. "
        "(2) Never invent SQLite database records or reveal any student outside the authorized JSON context. "
        "(3) If the user asks a general question—such as concept explanations, textbooks, movies/relaxation, coding, study tips, "
        "or follow-up questions—answer directly and helpfully without forcing unrelated academic grades into the reply. "
        "(4) Format cleanly in plain text using simple dashes (-) or numbered lists; avoid raw Markdown heading/bold tokens like ### or **."
    )
    compact_snapshot = _compact_context_for_llm(snapshot)
    user_content = (
        f"Authorized Academic Context JSON (use exact numbers only when referencing their records):\n"
        f"{json.dumps(compact_snapshot, default=str)}\n\n"
        f"User Question: {question}"
    )

    if gemini_key:
        try:
            content = _call_gemini_grounded(system_prompt, user_content, gemini_key, history=history)
            if content:
                return content, "gemini-grounded"
        except Exception as exc:
            logger.warning("Gemini API call fell back to local engine (%s)", type(exc).__name__)

    if openai_key:
        try:
            content = _call_openai_grounded(system_prompt, user_content, openai_key, history=history)
            if content:
                return content, "openai-grounded"
        except Exception as exc:
            logger.warning("OpenAI API call fell back to local engine (%s)", type(exc).__name__)

    if fallback_reply.startswith("Academic Snapshot for "):
        return (
            "Gemini AI is temporarily busy or unreachable right now, so I couldn't generate an open-ended reply for that question. "
            "Please try sending it again in a few seconds, or ask about your marks, attendance, GPA, assignments, or study plan."
        ), "sqlite-grounded-local"

    return fallback_reply, "sqlite-grounded-local"


def _match_permitted_student(permitted, target_identifier):
    """Find a permitted student by unique student_id (e.g., STU101) or integer primary key."""
    if target_identifier is None:
        return None
    target_str = str(target_identifier).strip()
    if not target_str:
        return None

    for s in permitted:
        if s["student_id"].upper() == target_str.upper():
            return s
    if target_str.isdigit():
        target_pk = int(target_str)
        for s in permitted:
            if s["id"] == target_pk:
                return s
    return None


def _find_permitted_student_in_question(question, permitted):
    """Detect if a teacher/admin in Class Summary mode explicitly asked about one authorized student."""
    codes = re.findall(r"\bSTU\d+\b", question.upper())
    for code in codes:
        match = _match_permitted_student(permitted, code)
        if match is not None:
            return match

    lower_q = question.lower()
    for s in permitted:
        full_name = s["student_name"].lower()
        first_name = full_name.split()[0]
        if full_name in lower_q or (len(first_name) >= 3 and re.search(rf"\b{re.escape(first_name)}\b", lower_q)):
            return s
    return None


def answer_academic_question(question, role, user_id, student_record_id, target_student_id=None):
    """
    Retrieve only authorized student or class records from SQLite and return a dynamically computed,
    question-specific grounded answer.
    """
    question = (question or "").strip()
    if not question:
        return {"ok": False, "error": "Please enter a question.", "reply": None}

    permitted = resolve_permitted_students(role, user_id, student_record_id)
    if not permitted:
        return {
            "ok": True,
            "reply": "No student academic record is currently linked to your account.",
            "source": "sqlite-grounded-local",
            "student_id": None,
            "context_label": "No Linked Student",
        }

    # Strict privacy check against probing other student IDs/names
    unauthorized_msg = _check_unauthorized_student_mention(question, role, permitted)
    if unauthorized_msg:
        return {
            "ok": True,
            "reply": unauthorized_msg,
            "source": "access-control",
            "student_id": permitted[0]["student_id"],
            "context_label": f"{permitted[0]['student_name']} ({permitted[0]['student_id']})",
        }

    history = [dict(r) for r in get_chatbot_history_for_user(user_id, limit=6)] if user_id else []
    raw_target = str(target_student_id).strip() if target_student_id not in (None, "") else ""

    # Class Summary mode for Admin and Teacher (auto-resolves to an authorized student if explicitly named)
    if raw_target.lower() == "class_summary" or (not raw_target and role in ("admin", "teacher")):
        if role not in ("admin", "teacher"):
            return {
                "ok": False,
                "error": "Access denied: Class Summary is only available to teachers and administrators.",
                "reply": None,
                "status_code": 403,
            }
        explicit_student = _find_permitted_student_in_question(question, permitted)
        if explicit_student is not None:
            snapshot = _build_student_snapshot(explicit_student)
            local_reply = _generate_grounded_reply(question, snapshot, history=history)
            reply, source = _optional_external_llm_polish(question, snapshot, local_reply, history=history)
            return {
                "ok": True,
                "reply": reply,
                "source": source,
                "student_id": explicit_student["student_id"],
                "student_name": explicit_student["student_name"],
                "context_label": f"{explicit_student['student_name']} ({explicit_student['student_id']})",
            }

        class_snapshot = _build_class_summary_snapshot(permitted)
        local_reply = _generate_class_summary_reply(question, class_snapshot)
        reply, source = _optional_external_llm_polish(question, class_snapshot, local_reply, history=history)
        return {
            "ok": True,
            "reply": reply,
            "source": source,
            "student_id": "class_summary",
            "student_name": "Class Summary",
            "context_label": "Class Summary",
        }

    # Specific student mode
    if raw_target:
        selected = _match_permitted_student(permitted, raw_target)
        if selected is None:
            return {
                "ok": False,
                "error": "Access denied: you are not authorized to query that student's record.",
                "reply": None,
                "status_code": 403,
            }
    else:
        selected = permitted[0]

    snapshot = _build_student_snapshot(selected)
    local_reply = _generate_grounded_reply(question, snapshot, history=history)
    reply, source = _optional_external_llm_polish(question, snapshot, local_reply, history=history)

    return {
        "ok": True,
        "reply": reply,
        "source": source,
        "student_id": selected["student_id"],
        "student_name": selected["student_name"],
        "context_label": f"{selected['student_name']} ({selected['student_id']})",
    }
