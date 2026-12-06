import math


def get_risk_badge_class(risk_level):
    """Return Bootstrap badge classes for an early-warning risk level."""
    if risk_level == "On Track":
        return "bg-success-subtle text-success"
    if risk_level == "Moderate Risk":
        return "bg-warning-subtle text-warning-emphasis"
    return "bg-danger-subtle text-danger"


def evaluate_early_warnings(
    student,
    latest_prediction=None,
    exam_history=None,
    subject_summary=None,
):
    """
    Evaluate early warning indicators using stored metrics, exam score trends,
    weak subjects, and latest AI predicted final marks.
    """
    warnings = []
    attendance = float(student["attendance_percentage"])
    prev_marks = float(student["previous_exam_marks"])
    assignment_marks = float(student["assignment_marks"])
    study_hours = float(student["study_hours_per_week"])

    if attendance < 75.0:
        severity = "high" if attendance < 65.0 else "medium"
        warnings.append(
            {
                "title": "Low Attendance",
                "severity": severity,
                "message": (
                    f"Attendance is {attendance}% (below the 75% minimum threshold). "
                    "Frequent absences increase the risk of missing core concepts."
                ),
            }
        )

    if prev_marks < 60.0:
        warnings.append(
            {
                "title": "Low Previous Exam Score",
                "severity": "high",
                "message": (
                    f"Previous exam score is {prev_marks}% (below 60%). "
                    "Foundational revision is urgently needed."
                ),
            }
        )

    if assignment_marks < 65.0:
        warnings.append(
            {
                "title": "Weak Assignment Performance",
                "severity": "medium",
                "message": (
                    f"Assignment average is {assignment_marks}% (below 65%). "
                    "Consistent coursework completion needs improvement."
                ),
            }
        )

    if study_hours < 10.0:
        warnings.append(
            {
                "title": "Insufficient Weekly Study Hours",
                "severity": "medium",
                "message": (
                    f"Study time is {study_hours} hrs/week (below 10 hrs/week). "
                    "Additional structured self-study time is recommended."
                ),
            }
        )

    # Check declining performance across chronological exams
    if exam_history and len(exam_history) >= 2:
        first_exam = exam_history[0]
        last_exam = exam_history[-1]
        drop = round(float(last_exam["avg_percentage"]) - float(first_exam["avg_percentage"]), 1)
        if drop <= -4.0:
            warnings.append(
                {
                    "title": "Declining Exam Performance",
                    "severity": "high" if drop <= -6.0 else "medium",
                    "message": (
                        f"Average exam score declined from {first_exam['avg_percentage']}% "
                        f"({first_exam['exam_name']}) to {last_exam['avg_percentage']}% "
                        f"({last_exam['exam_name']}) ({drop}%)."
                    ),
                }
            )

    # Check subject-level weaknesses
    if subject_summary:
        critical_subjects = [s for s in subject_summary if float(s["avg_percentage"]) < 60.0]
        if critical_subjects:
            names = ", ".join(
                f"{s['subject_name']} ({s['avg_percentage']}%)" for s in critical_subjects
            )
            warnings.append(
                {
                    "title": "Subject Performance Alert",
                    "severity": "high",
                    "message": f"Below 60% average in: {names}.",
                }
            )

    if latest_prediction is not None:
        predicted_marks = float(latest_prediction["predicted_final_marks"])
        if predicted_marks < 60.0:
            warnings.append(
                {
                    "title": "Critical AI Forecast",
                    "severity": "high",
                    "message": (
                        f"AI model predicts {predicted_marks}/100 (Needs Support). "
                        "Schedule an academic support check-in."
                    ),
                }
            )
        elif predicted_marks < 75.0:
            warnings.append(
                {
                    "title": "Borderline AI Forecast",
                    "severity": "medium",
                    "message": (
                        f"AI model predicts {predicted_marks}/100 (Developing). "
                        "Targeted practice can push final marks above 75%."
                    ),
                }
            )

    high_count = sum(1 for w in warnings if w["severity"] == "high")
    if high_count >= 1 or len(warnings) >= 2:
        risk_level = "High Risk"
    elif len(warnings) == 1:
        risk_level = "Moderate Risk"
    else:
        risk_level = "On Track"

    return {
        "risk_level": risk_level,
        "risk_badge_class": get_risk_badge_class(risk_level),
        "warnings": warnings,
    }


def _subject_specific_tip(subject_name, avg_pct):
    """Return focused study guidance tailored to a specific subject."""
    lower = subject_name.lower()
    if "math" in lower:
        return (
            f"{subject_name} averages {avg_pct}%. Practice step-by-step proofs, "
            "work through 10–15 problem sets per topic, and build a formula sheet."
        )
    if "data structure" in lower:
        return (
            f"{subject_name} averages {avg_pct}%. Dry-run trees, graphs, and sorting "
            "algorithms on paper, then code timed implementations to solidify complexity analysis."
        )
    if "database" in lower:
        return (
            f"{subject_name} averages {avg_pct}%. Practice SQL joins, normalization exercises, "
            "and ER-to-relational schema problems twice a week."
        )
    if "python" in lower:
        return (
            f"{subject_name} averages {avg_pct}%. Solve small daily coding exercises focusing "
            "on functions, data structures, and debugging past lab tasks."
        )
    if "machine learning" in lower or "ai" in lower:
        return (
            f"{subject_name} averages {avg_pct}%. Review evaluation metrics (MAE, RMSE, R2), "
            "model assumptions, and trace worked numerical examples."
        )
    return (
        f"{subject_name} averages {avg_pct}%. Review lecture summaries, solve past questions, "
        "and schedule faculty doubt-clearing sessions."
    )


def generate_study_recommendations(
    student,
    latest_prediction=None,
    subject_summary=None,
    exam_history=None,
):
    """
    Generate personalized study recommendations using actual subject-level marks,
    exam trends, attendance, assignments, and study hours.
    """
    class_name = student["class_name"]
    attendance = float(student["attendance_percentage"])
    prev_marks = float(student["previous_exam_marks"])
    assignment_marks = float(student["assignment_marks"])
    study_hours = float(student["study_hours_per_week"])

    strongest_subject = subject_summary[0] if subject_summary else None
    weakest_subject = subject_summary[-1] if subject_summary else None

    metric_scores = {
        "Exam Preparation": prev_marks,
        "Assignments & Practice": assignment_marks,
        "Class Attendance": attendance,
        "Weekly Study Consistency": min((study_hours / 20.0) * 100.0, 100.0),
    }
    if weakest_subject is not None:
        metric_scores[weakest_subject["subject_name"]] = float(weakest_subject["avg_percentage"])

    primary_focus = min(metric_scores, key=metric_scores.get)
    weak_areas = []
    recommendations = []

    # Prioritize real subject-level recommendations when subject data exists
    if subject_summary:
        weak_subjects = [s for s in reversed(subject_summary) if float(s["avg_percentage"]) < 75.0]
        for sub in weak_subjects[:3]:
            avg_pct = float(sub["avg_percentage"])
            weak_areas.append(sub["subject_name"])
            recommendations.append(
                {
                    "area": f"{sub['subject_name']} ({sub['subject_code']})",
                    "priority": "High" if avg_pct < 60.0 else "Medium",
                    "advice": _subject_specific_tip(sub["subject_name"], avg_pct),
                }
            )
    elif prev_marks < 75.0:
        weak_areas.append("Exam Concept Mastery")
        recommendations.append(
            {
                "area": "Exam Concept Mastery",
                "priority": "High" if prev_marks < 60.0 else "Medium",
                "advice": (
                    f"Previous exam marks are {prev_marks}% in {class_name}. "
                    "Review graded test mistakes and solve two timed mock papers each week."
                ),
            }
        )

    if exam_history and len(exam_history) >= 2:
        delta = round(
            float(exam_history[-1]["avg_percentage"]) - float(exam_history[0]["avg_percentage"]),
            1,
        )
        if delta <= -4.0:
            weak_areas.append("Exam Score Trend")
            recommendations.append(
                {
                    "area": "Reversing Score Decline",
                    "priority": "High",
                    "advice": (
                        f"Scores dropped by {abs(delta)}% from {exam_history[0]['exam_name']} "
                        f"to {exam_history[-1]['exam_name']}. Revisit recent syllabus modules "
                        "and take weekly checkpoint quizzes."
                    ),
                }
            )

    if assignment_marks < 75.0:
        weak_areas.append("Coursework & Assignments")
        recommendations.append(
            {
                "area": "Coursework & Assignments",
                "priority": "High" if assignment_marks < 65.0 else "Medium",
                "advice": (
                    f"Assignment average is {assignment_marks}%. Break upcoming {class_name} "
                    "assignments into small milestones 3 days before deadlines and attend lab office hours."
                ),
            }
        )

    if attendance < 80.0:
        weak_areas.append("Lecture Attendance")
        recommendations.append(
            {
                "area": "Lecture Attendance",
                "priority": "High" if attendance < 75.0 else "Medium",
                "advice": (
                    f"Current attendance is {attendance}%. Aim for 85%+ attendance over the "
                    "next month and catch up on missed lecture notes within 24 hours."
                ),
            }
        )

    if study_hours < 14.0:
        weak_areas.append("Study Schedule")
        target_hours = 14 if study_hours < 10 else 16
        recommendations.append(
            {
                "area": "Study Schedule",
                "priority": "High" if study_hours < 10.0 else "Medium",
                "advice": (
                    f"Current study time is {study_hours} hrs/week. Increase to "
                    f"{target_hours} hrs/week using daily 45-minute focused study blocks."
                ),
            }
        )

    if latest_prediction is not None and float(latest_prediction["predicted_final_marks"]) < 75.0:
        pred_val = float(latest_prediction["predicted_final_marks"])
        recommendations.append(
            {
                "area": "Final Exam Readiness",
                "priority": "High" if pred_val < 60.0 else "Medium",
                "advice": (
                    f"Projected final score is {pred_val}/100. Focus first on {primary_focus} "
                    "and re-run AI prediction after recording updated exam/study progress."
                ),
            }
        )

    if not recommendations:
        strong_label = (
            f" (strongest in {strongest_subject['subject_name']} at {strongest_subject['avg_percentage']}%)"
            if strongest_subject
            else ""
        )
        recommendations.append(
            {
                "area": "Academic Enrichment",
                "priority": "Maintenance",
                "advice": (
                    f"Consistent high performance in {class_name}{strong_label}. "
                    f"Maintain your {study_hours} hrs/week routine and tackle advanced practice problems."
                ),
            }
        )

    return {
        "primary_focus": primary_focus,
        "strongest_subject": strongest_subject,
        "weakest_subject": weakest_subject,
        "weak_areas": weak_areas,
        "recommendations": recommendations,
    }


def compute_attendance_performance_correlation(students):
    """
    Compute Pearson correlation between attendance_percentage and previous_exam_marks
    plus scatter plot points for dashboard visualization.
    """
    points = [
        {
            "x": float(s["attendance_percentage"]),
            "y": float(s["previous_exam_marks"]),
            "label": s["student_name"],
        }
        for s in students
    ]
    n = len(points)
    if n < 2:
        return {"correlation": None, "interpretation": "Not enough records", "points": points}

    mean_x = sum(p["x"] for p in points) / n
    mean_y = sum(p["y"] for p in points) / n
    num = sum((p["x"] - mean_x) * (p["y"] - mean_y) for p in points)
    den_x = math.sqrt(sum((p["x"] - mean_x) ** 2 for p in points))
    den_y = math.sqrt(sum((p["y"] - mean_y) ** 2 for p in points))

    if den_x == 0 or den_y == 0:
        return {"correlation": None, "interpretation": "Insufficient variance", "points": points}

    r = round(num / (den_x * den_y), 2)
    if r >= 0.7:
        interp = "Strong positive correlation"
    elif r >= 0.4:
        interp = "Moderate positive correlation"
    elif r >= 0.1:
        interp = "Weak positive correlation"
    elif r <= -0.4:
        interp = "Negative correlation"
    else:
        interp = "Minimal linear correlation"

    return {"correlation": r, "interpretation": interp, "points": points}
