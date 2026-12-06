import math

from analytics import evaluate_early_warnings, generate_study_recommendations
from models.predict import (
    get_active_model_version,
    load_metadata,
    load_model,
    predict_final_marks,
)

# Demonstration defaults used ONLY when a student record has missing/incomplete fields
DEFAULT_ATTENDANCE = 75.0
DEFAULT_DAILY_STUDY_HOURS = 2.0
DEFAULT_PREVIOUS_EXAM_MARKS = 68.0
DEFAULT_ASSIGNMENT_MARKS = 70.0


def _is_valid_number(val, min_val, max_val):
    """Verify a value is a finite float within [min_val, max_val]."""
    try:
        num = float(val)
    except (TypeError, ValueError):
        return False
    return math.isfinite(num) and min_val <= num <= max_val


def validate_simulator_inputs(payload):
    """
    Validate simulator inputs on the server.
    Returns (cleaned_dict, error_message).
    """
    required = [
        ("attendance_percentage", 0.0, 100.0, "Attendance must be between 0 and 100%."),
        ("daily_study_hours", 0.0, 12.0, "Daily study hours must be between 0 and 12."),
        ("previous_exam_marks", 0.0, 100.0, "Previous exam / assessment marks must be between 0 and 100."),
        ("assignment_marks", 0.0, 100.0, "Assignment marks must be between 0 and 100."),
    ]
    cleaned = {}
    for key, low, high, err_msg in required:
        if key not in payload or payload[key] in (None, ""):
            return None, f"Missing required input: {key}."
        if not _is_valid_number(payload[key], low, high):
            return None, err_msg
        cleaned[key] = round(float(payload[key]), 2)

    cleaned["study_hours_per_week"] = round(cleaned["daily_study_hours"] * 7.0, 2)
    return cleaned, None


def extract_student_baseline(student):
    """
    Extract actual academic inputs from a SQLite student row.
    Reports whether any fields were missing so incomplete records are handled gracefully
    without writing anything back to the database.
    """
    missing_fields = []

    raw_att = student["attendance_percentage"]
    if raw_att is None or not _is_valid_number(raw_att, 0.0, 100.0):
        missing_fields.append("attendance_percentage")
        att = DEFAULT_ATTENDANCE
    else:
        att = round(float(raw_att), 1)

    raw_study = student["study_hours_per_week"]
    if raw_study is None or not _is_valid_number(raw_study, 0.0, 168.0):
        missing_fields.append("study_hours_per_week")
        daily_study = DEFAULT_DAILY_STUDY_HOURS
    else:
        daily_study = round(min(max(float(raw_study) / 7.0, 0.0), 12.0), 1)

    raw_prev = student["previous_exam_marks"]
    if raw_prev is None or not _is_valid_number(raw_prev, 0.0, 100.0):
        missing_fields.append("previous_exam_marks")
        prev_marks = DEFAULT_PREVIOUS_EXAM_MARKS
    else:
        prev_marks = round(float(raw_prev), 1)

    raw_assign = student["assignment_marks"]
    if raw_assign is None or not _is_valid_number(raw_assign, 0.0, 100.0):
        missing_fields.append("assignment_marks")
        assign_marks = DEFAULT_ASSIGNMENT_MARKS
    else:
        assign_marks = round(float(raw_assign), 1)

    return {
        "attendance_percentage": att,
        "daily_study_hours": daily_study,
        "study_hours_per_week": round(daily_study * 7.0, 2),
        "previous_exam_marks": prev_marks,
        "assignment_marks": assign_marks,
        "has_incomplete_data": len(missing_fields) > 0,
        "missing_fields": missing_fields,
    }


def _illustrative_fallback_predict(
    attendance_percentage,
    daily_study_hours,
    previous_exam_marks,
    assignment_marks,
):
    """
    Illustrative fallback formula used ONLY if the trained ML model file is unavailable.
    Normalizes daily study hours to 100 using a max of 6 hours and clamps to [0, 100].
    """
    study_norm = min(max((daily_study_hours / 6.0) * 100.0, 0.0), 100.0)
    score = (
        0.25 * attendance_percentage
        + 0.20 * study_norm
        + 0.20 * previous_exam_marks
        + 0.15 * assignment_marks
        + 0.20 * previous_exam_marks
    )
    return round(min(max(score, 0.0), 100.0), 2)


def predict_with_trained_or_fallback(
    previous_exam_marks,
    attendance_percentage,
    assignment_marks,
    daily_study_hours,
    course_domain="",
):
    """
    Predict score using the existing trained ML model in models/predict.py.
    Falls back to the documented illustrative formula only if the .pkl model is missing.
    """
    study_hours_per_week = min(max(float(daily_study_hours) * 7.0, 0.0), 168.0)
    try:
        load_model()
        score = predict_final_marks(
            previous_exam_marks=previous_exam_marks,
            attendance_percentage=attendance_percentage,
            assignment_marks=assignment_marks,
            study_hours_per_week=study_hours_per_week,
            course_domain=course_domain,
        )
        metadata = load_metadata()
        model_name = metadata.get("selected_model", "Trained ML Model")
        return {
            "score": score,
            "used_trained_model": True,
            "model_name": model_name,
            "model_version": get_active_model_version(),
            "is_synthetic_demo": bool(metadata.get("is_synthetic_demo", False)),
            "prediction_label": f"Trained ML Model ({model_name})",
        }
    except FileNotFoundError:
        score = _illustrative_fallback_predict(
            attendance_percentage=attendance_percentage,
            daily_study_hours=daily_study_hours,
            previous_exam_marks=previous_exam_marks,
            assignment_marks=assignment_marks,
        )
        return {
            "score": score,
            "used_trained_model": False,
            "model_name": "Illustrative Formula",
            "is_synthetic_demo": True,
            "prediction_label": "Demonstration estimate — not a trained ML prediction.",
        }


def generate_simulator_insights(
    student,
    baseline_inputs,
    simulated_inputs,
    current_score,
    simulated_score,
    subject_summary=None,
):
    """
    Generate transparent, rule-based academic insights grounded in the selected
    student's actual data, simulated changes, and model drivers.
    """
    insights = []
    diff = round(simulated_score - current_score, 2)

    # 1. Explain net simulated change
    if abs(diff) < 0.01:
        insights.append(
            "Your simulated inputs produce the same predicted score as your current academic record. "
            "Adjust attendance, study hours, or marks to explore improvement scenarios."
        )
    elif diff > 0:
        changes = []
        if simulated_inputs["attendance_percentage"] != baseline_inputs["attendance_percentage"]:
            changes.append(
                f"attendance from {baseline_inputs['attendance_percentage']}% to {simulated_inputs['attendance_percentage']}%"
            )
        if simulated_inputs["daily_study_hours"] != baseline_inputs["daily_study_hours"]:
            changes.append(
                f"daily study hours from {baseline_inputs['daily_study_hours']}h to {simulated_inputs['daily_study_hours']}h"
            )
        if simulated_inputs["previous_exam_marks"] != baseline_inputs["previous_exam_marks"]:
            changes.append(
                f"exam/assessment marks from {baseline_inputs['previous_exam_marks']}% to {simulated_inputs['previous_exam_marks']}%"
            )
        if simulated_inputs["assignment_marks"] != baseline_inputs["assignment_marks"]:
            changes.append(
                f"assignment average from {baseline_inputs['assignment_marks']}% to {simulated_inputs['assignment_marks']}%"
            )
        change_desc = ", ".join(changes) if changes else "simulated inputs"
        insights.append(
            f"Adjusting {change_desc} improves {student['student_name']}'s estimated score by +{diff} marks "
            f"(from {current_score}/100 to {simulated_score}/100)."
        )
    else:
        insights.append(
            f"These simulated inputs reduce {student['student_name']}'s estimated score by {diff} marks "
            f"(from {current_score}/100 to {simulated_score}/100). Maintaining current benchmarks is advised."
        )

    # 2. Identify strongest academic driver based on the trained model weights/data
    prev_val = simulated_inputs["previous_exam_marks"]
    att_val = simulated_inputs["attendance_percentage"]
    assign_val = simulated_inputs["assignment_marks"]
    weekly_study = simulated_inputs["study_hours_per_week"]

    try:
        model = load_model()
        reg = model.named_steps.get("regressor", model) if hasattr(model, "named_steps") else model
        if hasattr(reg, "coef_") and len(reg.coef_) >= 4:
            contributions = {
                "Previous Exam / Assessment Marks": float(reg.coef_[0]) * (prev_val / 100.0),
                "Attendance Percentage": float(reg.coef_[1]) * (att_val / 100.0),
                "Assignment Marks": float(reg.coef_[2]) * (assign_val / 100.0),
                "Weekly Study Hours": float(reg.coef_[3]) * (weekly_study / 35.0),
            }
            top_driver = max(contributions, key=contributions.get)
            insights.append(
                f"{top_driver} is currently the strongest positive contributor in the trained model's prediction."
            )
    except FileNotFoundError:
        pass

    # 3. Reuse existing early-warning & study recommendation rules for actionable guidance
    simulated_student_proxy = {
        "class_name": student["class_name"],
        "attendance_percentage": simulated_inputs["attendance_percentage"],
        "previous_exam_marks": simulated_inputs["previous_exam_marks"],
        "assignment_marks": simulated_inputs["assignment_marks"],
        "study_hours_per_week": simulated_inputs["study_hours_per_week"],
    }
    sim_pred_proxy = {"predicted_final_marks": simulated_score}
    warn = evaluate_early_warnings(simulated_student_proxy, latest_prediction=sim_pred_proxy)
    recs = generate_study_recommendations(
        simulated_student_proxy,
        latest_prediction=sim_pred_proxy,
        subject_summary=subject_summary,
    )

    if warn["warnings"]:
        insights.append(
            f"Simulated Risk Status: {warn['risk_level']} ({warn['warnings'][0]['title']}: {warn['warnings'][0]['message']})"
        )
    else:
        insights.append(
            "Under these simulated inputs, all academic risk thresholds are satisfied (On Track)."
        )

    if recs["recommendations"]:
        top_rec = recs["recommendations"][0]
        insights.append(f"Top Action ({top_rec['area']}): {top_rec['advice']}")

    return insights


def run_simulation(student, simulated_inputs=None, subject_summary=None):
    """
    Run baseline + simulated prediction comparison for a student without modifying SQLite.
    """
    baseline = extract_student_baseline(student)
    if simulated_inputs is None:
        simulated = dict(baseline)
    else:
        simulated = dict(simulated_inputs)

    course_hint = (student["course"] if "course" in student.keys() else "") or student["class_name"]
    current_res = predict_with_trained_or_fallback(
        previous_exam_marks=baseline["previous_exam_marks"],
        attendance_percentage=baseline["attendance_percentage"],
        assignment_marks=baseline["assignment_marks"],
        daily_study_hours=baseline["daily_study_hours"],
        course_domain=course_hint,
    )
    sim_res = predict_with_trained_or_fallback(
        previous_exam_marks=simulated["previous_exam_marks"],
        attendance_percentage=simulated["attendance_percentage"],
        assignment_marks=simulated["assignment_marks"],
        daily_study_hours=simulated["daily_study_hours"],
        course_domain=course_hint,
    )

    current_score = current_res["score"]
    simulated_score = sim_res["score"]
    diff = round(simulated_score - current_score, 2)
    pct_change = (
        round((diff / current_score) * 100.0, 1)
        if current_score > 0
        else None
    )

    if diff > 0.01:
        trend = "improved"
    elif diff < -0.01:
        trend = "declined"
    else:
        trend = "unchanged"

    insights = generate_simulator_insights(
        student=student,
        baseline_inputs=baseline,
        simulated_inputs=simulated,
        current_score=current_score,
        simulated_score=simulated_score,
        subject_summary=subject_summary,
    )

    return {
        "student": {
            "id": student["id"],
            "student_id": student["student_id"],
            "student_name": student["student_name"],
            "class_name": student["class_name"],
            "actual_final_marks": student["actual_final_marks"],
        },
        "baseline": baseline,
        "simulated": simulated,
        "current_prediction": current_score,
        "simulated_prediction": simulated_score,
        "difference": diff,
        "percentage_change": pct_change,
        "trend": trend,
        "used_trained_model": sim_res["used_trained_model"],
        "model_name": sim_res["model_name"],
        "is_synthetic_demo": sim_res["is_synthetic_demo"],
        "prediction_label": sim_res["prediction_label"],
        "insights": insights,
    }


def solve_target_assessment_marks(
    target_score,
    attendance_percentage,
    daily_study_hours,
    assignment_marks,
    course_domain="",
):
    """
    Calculate the required assessment/exam marks (0-100) to reach target_score
    under the given attendance, daily study hours, assignment average, and course domain.
    Never returns negative marks or marks above 100.
    """
    min_res = predict_with_trained_or_fallback(
        previous_exam_marks=0.0,
        attendance_percentage=attendance_percentage,
        assignment_marks=assignment_marks,
        daily_study_hours=daily_study_hours,
        course_domain=course_domain,
    )
    max_res = predict_with_trained_or_fallback(
        previous_exam_marks=100.0,
        attendance_percentage=attendance_percentage,
        assignment_marks=assignment_marks,
        daily_study_hours=daily_study_hours,
        course_domain=course_domain,
    )

    min_attainable = min_res["score"]
    max_attainable = max_res["score"]
    target_score = round(float(target_score), 2)

    if target_score <= min_attainable:
        return {
            "target_score": target_score,
            "achievable": True,
            "required_marks": 0.0,
            "min_attainable": min_attainable,
            "max_attainable": max_attainable,
            "prediction_label": max_res["prediction_label"],
            "message": (
                f"Target of {target_score}/100 is already achievable (even at 0% on the next assessment, "
                f"predicted score is {min_attainable}/100)."
            ),
        }

    if target_score > max_attainable:
        return {
            "target_score": target_score,
            "achievable": False,
            "required_marks": None,
            "min_attainable": min_attainable,
            "max_attainable": max_attainable,
            "prediction_label": max_res["prediction_label"],
            "message": (
                f"Target of {target_score}/100 is not achievable with attendance={attendance_percentage}%, "
                f"study={daily_study_hours} hrs/day, and assignments={assignment_marks}%. "
                f"Maximum attainable prediction at 100% assessment marks is {max_attainable}/100."
            ),
        }

    # Binary search across [0.0, 100.0] using the actual prediction function
    low = 0.0
    high = 100.0
    for _ in range(40):
        mid = (low + high) / 2.0
        mid_score = predict_with_trained_or_fallback(
            previous_exam_marks=mid,
            attendance_percentage=attendance_percentage,
            assignment_marks=assignment_marks,
            daily_study_hours=daily_study_hours,
            course_domain=course_domain,
        )["score"]
        if mid_score >= target_score:
            high = mid
        else:
            low = mid

    required_marks = round(min(max(high, 0.0), 100.0), 1)
    return {
        "target_score": target_score,
        "achievable": True,
        "required_marks": required_marks,
        "min_attainable": min_attainable,
        "max_attainable": max_attainable,
        "prediction_label": max_res["prediction_label"],
        "message": (
            f"To reach {target_score}/100, you need at least {required_marks}% in your next "
            f"internal assessment / exam (holding attendance at {attendance_percentage}%, "
            f"study at {daily_study_hours} hrs/day, and assignments at {assignment_marks}%)."
        ),
    }
