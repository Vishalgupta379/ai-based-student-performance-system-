"""
Backend mathematical calculation, validation, what-if projection, scenario comparison,
and insights logic for the EduPredict Attendance Shortage Calculator.
"""

import math


def calculate_current_attendance(attended, total):
    """
    Calculate current attendance percentage:
    Current Attendance = (Classes Attended / Total Classes Conducted) * 100
    """
    return round((int(attended) / int(total)) * 100.0, 2)


def classify_attendance_status(current_pct, target_pct):
    """
    Determine Safe (Green), Warning (Yellow), or Shortage (Red) status:
    - Safe: current >= target + 5.0 percentage points
    - Warning: target <= current < target + 5.0 percentage points
    - Shortage: current < target
    """
    diff = round(float(current_pct) - float(target_pct), 2)
    if float(current_pct) < float(target_pct) - 1e-9:
        return "Shortage", "danger", diff
    if diff >= 5.0 - 1e-9:
        return "Safe", "success", diff
    return "Warning", "warning", diff


def calculate_required_classes(attended, total, target):
    """
    Calculate the minimum consecutive additional classes required to reach target (%):
    ceil((Target * Total Classes - Classes Attended) / (1 - Target)),
    where Target is expressed as a decimal.

    Handles 100% targets without division by zero.
    Returns (classes_needed_or_None, target_achieved_bool, impossible_100_bool).
    """
    att = int(attended)
    tot = int(total)
    target_val = float(target)
    current_raw = (att / tot) * 100.0

    if current_raw >= target_val - 1e-9:
        return 0, True, False

    if target_val >= 100.0 - 1e-9:
        return None, False, True

    target_dec = target_val / 100.0
    raw_needed = ((target_dec * tot) - att) / (1.0 - target_dec)
    needed = max(0, int(math.ceil(raw_needed - 1e-9)))

    # Mathematically verify rounding at boundary
    while needed > 0 and ((att + needed - 1) / (tot + needed - 1)) * 100.0 >= target_val - 1e-9:
        needed -= 1
    while ((att + needed) / (tot + needed)) * 100.0 < target_val - 1e-9:
        needed += 1

    return needed, False, False


def calculate_allowable_absences(attended, total, target):
    """
    Calculate the maximum future classes a student can miss while staying >= target (%):
    floor((Classes Attended / Target) - Total Classes).
    Returns 0 if current attendance is below target or target == 100%.
    """
    att = int(attended)
    tot = int(total)
    target_val = float(target)
    current_raw = (att / tot) * 100.0

    if current_raw < target_val - 1e-9 or target_val >= 100.0 - 1e-9:
        return 0

    target_dec = target_val / 100.0
    raw_misses = (att / target_dec) - tot
    misses = max(0, int(math.floor(raw_misses + 1e-9)))

    # Verify mathematical invariant: att / (tot + misses) >= target_dec
    while misses > 0 and ((att / (tot + misses)) * 100.0) < target_val - 1e-9:
        misses -= 1

    return misses


def calculate_projected_attendance(attended, total, future_attended, future_missed):
    """
    Calculate hypothetical projected attendance percentage:
    (Attended + Future Attended) / (Total + Future Attended + Future Missed) * 100.
    """
    att = int(attended)
    tot = int(total)
    f_att = int(future_attended)
    f_miss = int(future_missed)

    new_total = tot + f_att + f_miss
    new_att = att + f_att
    projected_pct = round((new_att / new_total) * 100.0, 2) if new_total > 0 else 0.0
    return {
        "future_attended": f_att,
        "future_missed": f_miss,
        "projected_attended": new_att,
        "projected_total": new_total,
        "projected_percentage": projected_pct,
    }


def build_attendance_scenarios(attended, total, target, upcoming_window=10):
    """
    Dynamically evaluate Scenarios A, B, and C over an adjustable upcoming class count:
    - Scenario A: Attend all upcoming classes
    - Scenario B: Miss 2 upcoming classes
    - Scenario C: Miss 5 upcoming classes
    """
    try:
        window = int(upcoming_window)
    except (TypeError, ValueError):
        window = 10
    if window < 1:
        window = 10

    b_total = max(window, 2)
    b_miss = 2
    b_att = b_total - b_miss

    c_total = max(window, 5)
    c_miss = 5
    c_att = c_total - c_miss

    specs = [
        ("Scenario A", f"Attend all {window} upcoming classes", window, 0, window),
        ("Scenario B", f"Miss 2 upcoming classes (attend {b_att} of {b_total})", b_att, b_miss, b_total),
        ("Scenario C", f"Miss 5 upcoming classes (attend {c_att} of {c_total})", c_att, c_miss, c_total),
    ]

    scenarios = []
    for code, description, f_att, f_miss, span in specs:
        proj = calculate_projected_attendance(attended, total, f_att, f_miss)
        st_label, st_color, diff = classify_attendance_status(proj["projected_percentage"], target)
        scenarios.append(
            {
                "code": code,
                "description": description,
                "span": span,
                "future_attended": f_att,
                "future_missed": f_miss,
                "projected_attended": proj["projected_attended"],
                "projected_total": proj["projected_total"],
                "projected_percentage": proj["projected_percentage"],
                "status_label": st_label,
                "status_color": st_color,
                "diff_from_target": diff,
                "maintains_target": proj["projected_percentage"] >= float(target) - 1e-9,
            }
        )
    return scenarios, window


def generate_attendance_insights(current_pct, target_pct, classes_needed, allowable_misses, impossible_100=False):
    """Generate dynamic, data-driven attendance recommendations without hardcoded examples."""
    insights = []
    target_disp = f"{round(target_pct, 2):g}%"
    diff = round(current_pct - target_pct, 2)

    if current_pct >= target_pct + 5.0 - 1e-9:
        insights.append("Your attendance is excellent and comfortably above the target. Keep maintaining your consistency.")
    elif current_pct >= target_pct - 1e-9:
        insights.append(
            f"You are slightly above your {target_disp} target (+{diff}%). Stay consistent so unexpected absences do not pull you under."
        )
    else:
        insights.append(
            f"Your attendance ({current_pct}%) is {abs(diff)}% below {target_disp}. You need to attend upcoming classes regularly."
        )

    if impossible_100:
        insights.append(
            "Because at least one class has been missed, reaching 100% is mathematically unreachable once classes have been conducted."
        )
    elif classes_needed and classes_needed > 0:
        insights.append(
            f"You need to attend {classes_needed} consecutive classes without missing any to reach {target_disp}."
        )
    elif current_pct >= target_pct - 1e-9:
        if target_pct >= 100.0 - 1e-9:
            insights.append("No future classes can be missed while maintaining a 100% attendance target.")
        elif allowable_misses > 0:
            insights.append(
                f"You can safely miss {allowable_misses} additional class(es) while maintaining at least {target_disp} attendance."
            )
        else:
            insights.append(
                f"You are at the exact {target_disp} boundary with 0 allowable misses right now."
            )

    return insights


def validate_and_calculate_attendance(
    total_classes,
    classes_attended,
    target_percentage=75.0,
    future_attended=0,
    future_missed=0,
    upcoming_window=10,
):
    """
    Validate inputs and compute the full Attendance Shortage Calculator result bundle.
    Returns (result_dict, error_message).
    """
    try:
        total_int = int(total_classes)
        attended_int = int(classes_attended)
    except (TypeError, ValueError):
        return None, "Total classes conducted and classes attended must be valid whole numbers."

    try:
        target_val = float(target_percentage)
    except (TypeError, ValueError):
        return None, "Required attendance percentage must be a valid number."

    if total_int <= 0:
        return None, "Total classes conducted must be greater than zero."
    if attended_int < 0:
        return None, "Classes attended cannot be negative."
    if attended_int > total_int:
        return None, "Attended classes cannot exceed total classes conducted."
    if not (0.0 < target_val <= 100.0):
        return None, "Attendance target must be greater than 0 and at most 100."

    try:
        f_att_int = int(future_attended)
        f_miss_int = int(future_missed)
    except (TypeError, ValueError):
        return None, "Future attended and future missed classes must be non-negative whole numbers."
    if f_att_int < 0 or f_miss_int < 0:
        return None, "Future attended and future missed classes cannot be negative."

    current_pct = calculate_current_attendance(attended_int, total_int)
    status_label, status_color, diff_from_target = classify_attendance_status(current_pct, target_val)
    classes_needed, target_achieved, impossible_100 = calculate_required_classes(
        attended_int, total_int, target_val
    )
    allowable_misses = calculate_allowable_absences(attended_int, total_int, target_val)

    target_disp = f"{round(target_val, 2):g}%"
    needed_after_attended = attended_int if target_achieved or classes_needed is None else attended_int + classes_needed
    needed_after_total = total_int if target_achieved or classes_needed is None else total_int + classes_needed
    needed_after_pct = (
        round((needed_after_attended / needed_after_total) * 100.0, 2)
        if needed_after_total > 0
        else 0.0
    )

    if target_achieved:
        required_message = "Congratulations! You have already reached your attendance target."
    elif impossible_100:
        required_message = (
            "100% attendance is impossible to achieve once classes have been conducted with at least one absence."
        )
    else:
        required_message = (
            f"Attend the next {classes_needed} consecutive class(es) without missing any "
            f"to reach {needed_after_attended}/{needed_after_total} ({needed_after_pct}%)."
        )

    safe_after_total = total_int + allowable_misses
    safe_after_pct = (
        round((attended_int / safe_after_total) * 100.0, 2)
        if safe_after_total > 0
        else 0.0
    )

    if current_pct < target_val - 1e-9:
        miss_message = (
            "Your attendance is already below the required percentage. Avoid missing further classes "
            "and attend upcoming classes to improve it."
        )
    elif target_val >= 100.0 - 1e-9:
        miss_message = "At a 100% target, no future classes can be missed."
    elif allowable_misses > 0:
        miss_message = (
            f"You can skip up to {allowable_misses} upcoming class(es) and still stay at "
            f"{attended_int}/{safe_after_total} ({safe_after_pct}% \u2265 {target_disp})."
        )
    else:
        miss_message = (
            f"You are right at the {target_disp} threshold — 0 upcoming classes can be skipped safely."
        )

    proj = calculate_projected_attendance(attended_int, total_int, f_att_int, f_miss_int)
    proj_status, proj_color, proj_diff = classify_attendance_status(
        proj["projected_percentage"], target_val
    )
    scenarios, clean_window = build_attendance_scenarios(
        attended_int, total_int, target_val, upcoming_window=upcoming_window
    )
    insights = generate_attendance_insights(
        current_pct, target_val, classes_needed, allowable_misses, impossible_100=impossible_100
    )

    return {
        "total_classes": total_int,
        "classes_attended": attended_int,
        "target_percentage": round(target_val, 2),
        "current_percentage": current_pct,
        "diff_from_target": diff_from_target,
        "status_label": status_label,
        "status_color": status_color,
        "target_achieved": target_achieved,
        "impossible_100": impossible_100,
        "classes_needed": 0 if classes_needed is None else classes_needed,
        "classes_needed_display": "Impossible" if impossible_100 else str(classes_needed),
        "needed_after_attended": needed_after_attended,
        "needed_after_total": needed_after_total,
        "needed_after_percentage": needed_after_pct,
        "allowable_misses": allowable_misses,
        "safe_after_total": safe_after_total,
        "safe_after_percentage": safe_after_pct,
        "required_message": required_message,
        "miss_message": miss_message,
        "what_if": {
            **proj,
            "status_label": proj_status,
            "status_color": proj_color,
            "diff_from_target": proj_diff,
        },
        "scenarios": scenarios,
        "upcoming_window": clean_window,
        "insights": insights,
    }, None
