import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import warnings

import joblib
import numpy as np
import pandas as pd
import sklearn

from config import BASE_DIR, resolve_db_path

logger = logging.getLogger("edupredict")

MODEL_PATH = os.path.join(BASE_DIR, "models", "student_performance_model.pkl")
METADATA_PATH = os.path.join(BASE_DIR, "models", "model_metadata.json")
DB_PATH = resolve_db_path()

FEATURE_COLUMNS = [
    "previous_exam_marks",
    "attendance_percentage",
    "assignment_marks",
    "study_hours_per_week",
    "course_domain",
]

_cached_model = None
_cached_metadata = None
_cached_model_version = None


def reload_model():
    """Clear in-memory model/metadata cache so newly trained artifacts reload immediately."""
    global _cached_model, _cached_metadata, _cached_model_version
    _cached_model = None
    _cached_metadata = None
    _cached_model_version = None


def get_active_model_version():
    """
    Return a deterministic version identifier derived from model_metadata.json and
    the serialized .pkl model file digest so artifact updates automatically
    distinguish current predictions from historical ones.
    """
    global _cached_model_version
    if _cached_model_version is not None:
        return _cached_model_version

    metadata = load_metadata()
    explicit = str(metadata.get("model_version") or "").strip()
    if explicit:
        _cached_model_version = explicit
        return _cached_model_version

    selected_model = str(metadata.get("selected_model") or "trained-model").lower()
    model_slug = re.sub(r"[^a-z0-9]+", "-", selected_model).strip("-") or "model"
    trained_at = str(metadata.get("trained_at_utc") or "")
    date_tag = re.sub(r"[^0-9]", "", trained_at[:10]) or "undated"

    sha8 = "nofile"
    if os.path.exists(MODEL_PATH):
        h = hashlib.sha256()
        with open(MODEL_PATH, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        sha8 = h.hexdigest()[:8]

    _cached_model_version = f"uci-id320-{model_slug}-{date_tag}-{sha8}"
    return _cached_model_version


def classify_performance_status(predicted_marks):
    """
    Classify predicted final exam marks using clear academic thresholds:
    - >= 75.0 : On Track
    - 60.0 to 74.99 : Developing
    - < 60.0 : Needs Support
    """
    score = float(predicted_marks)
    if score >= 75.0:
        return "On Track"
    if score >= 60.0:
        return "Developing"
    return "Needs Support"


def _validate_loaded_pipeline(model):
    """Run a single lightweight prediction probe to catch cross-version pickle breakages early."""
    probe = pd.DataFrame(
        [
            {
                "previous_exam_marks": 75.0,
                "attendance_percentage": 85.0,
                "assignment_marks": 80.0,
                "study_hours_per_week": 10.0,
                "course_domain": "Mathematics",
            }
        ],
        columns=FEATURE_COLUMNS,
    )
    pred = float(model.predict(probe)[0])
    if not math.isfinite(pred):
        raise ValueError("Loaded ML model returned non-finite prediction during validation probe.")


def load_model():
    """
    Load and return the saved scikit-learn pipeline from disk.
    If the serialized artifact is missing or incompatible with the runtime
    scikit-learn version, transparently rebuild the validated pipeline in memory
    from the local UCI dataset.
    """
    global _cached_model
    if _cached_model is not None:
        return _cached_model

    load_err = None
    version_mismatch = False
    if os.path.exists(MODEL_PATH):
        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                candidate = joblib.load(MODEL_PATH)
                _validate_loaded_pipeline(candidate)
                for w in caught:
                    if "InconsistentVersionWarning" in w.category.__name__:
                        version_mismatch = True
                        break
                if not version_mismatch:
                    _cached_model = candidate
                    return _cached_model
        except Exception as exc:
            load_err = exc
    else:
        load_err = FileNotFoundError(f"Trained model not found at '{MODEL_PATH}'.")

    try:
        from train_model import fit_best_pipeline_in_memory

        reason = (
            f"scikit-learn version mismatch with runtime {sklearn.__version__}"
            if version_mismatch
            else str(load_err)
        )
        logger.warning(
            "Rebuilding EduPredict ML pipeline in memory from local UCI dataset (%s).",
            reason,
        )
        rebuilt_model, _selected_name, _results = fit_best_pipeline_in_memory()
        _validate_loaded_pipeline(rebuilt_model)
        _cached_model = rebuilt_model
        return _cached_model
    except Exception as rebuild_exc:
        if load_err is not None:
            raise load_err from rebuild_exc
        raise rebuild_exc


def load_metadata():
    """Load model metadata JSON if available."""
    global _cached_metadata
    if _cached_metadata is None and os.path.exists(METADATA_PATH):
        with open(METADATA_PATH, "r", encoding="utf-8") as f:
            _cached_metadata = json.load(f)
    return _cached_metadata or {}


def _infer_course_domain(course_hint=""):
    """Map an EduPredict course/class label onto UCI course_domain categories cleanly."""
    text = str(course_hint or "").lower()
    if (
        any(k in text for k in ("english", "lang", "arts", "humanities", "portuguese", "literature"))
        or re.search(r"\bba\b", text)
    ):
        return "Portuguese"
    if (
        any(k in text for k in ("math", "cs", "computer", "data", "ai", "science"))
        or re.search(r"\b(?:eng|engg|engineering)\b", text)
    ):
        return "Mathematics"
    return "Mathematics"


def explain_student_prediction(student, predicted_score=None):
    """
    Generate a concise, transparent driver summary from the student's actual
    metrics and the loaded scikit-learn pipeline weights.
    """
    prev_exam = float(_field_get(student, "previous_exam_marks", 0.0) or 0.0)
    att = float(_field_get(student, "attendance_percentage", 0.0) or 0.0)
    assign = float(_field_get(student, "assignment_marks", 0.0) or 0.0)
    study_wk = float(_field_get(student, "study_hours_per_week", 0.0) or 0.0)

    positive_signals = []
    if prev_exam >= 75.0:
        positive_signals.append(f"strong prior exams ({prev_exam}%)")
    if att >= 85.0:
        positive_signals.append(f"consistent attendance ({att}%)")
    if assign >= 80.0:
        positive_signals.append(f"coursework average ({assign}%)")
    if study_wk >= 14.0:
        positive_signals.append(f"dedicated study pace ({study_wk} hrs/wk)")

    improvement_areas = []
    if prev_exam < 70.0:
        improvement_areas.append(f"exam score ({prev_exam}%)")
    if att < 75.0:
        improvement_areas.append(f"attendance below 75% ({att}%)")
    if assign < 75.0:
        improvement_areas.append(f"assignment average ({assign}%)")
    if study_wk < 10.0:
        improvement_areas.append(f"weekly study time ({study_wk} hrs/wk)")

    primary_driver = "Previous Exam Performance"
    try:
        model = load_model()
        reg = model.named_steps.get("regressor", model) if hasattr(model, "named_steps") else model
        if hasattr(reg, "coef_") and len(reg.coef_) >= 4:
            weighted = {
                "Previous Exam Marks": abs(float(reg.coef_[0])) * (prev_exam / 100.0),
                "Attendance": abs(float(reg.coef_[1])) * (att / 100.0),
                "Assignment Marks": abs(float(reg.coef_[2])) * (assign / 100.0),
                "Weekly Study Hours": abs(float(reg.coef_[3])) * (study_wk / 35.0),
            }
            primary_driver = max(weighted, key=weighted.get)
    except Exception:
        pass

    if positive_signals and improvement_areas:
        summary = (
            f"Primary driver: {primary_driver}. Supported by {', '.join(positive_signals)}; "
            f"main upside from improving {', '.join(improvement_areas)}."
        )
    elif positive_signals:
        summary = f"Primary driver: {primary_driver}. Supported by {', '.join(positive_signals)}."
    elif improvement_areas:
        summary = f"Primary driver: {primary_driver}. Key upside from lifting {', '.join(improvement_areas)}."
    else:
        score_txt = f"{predicted_score}/100" if predicted_score is not None else "current forecast"
        summary = f"Primary driver: {primary_driver}, yielding a balanced forecast ({score_txt})."

    return {
        "primary_driver": primary_driver,
        "positive_signals": positive_signals,
        "improvement_areas": improvement_areas,
        "summary": summary,
    }


def predict_final_marks(
    previous_exam_marks,
    attendance_percentage,
    assignment_marks,
    study_hours_per_week,
    course_domain="",
):
    """
    Predict final exam marks (0-100) using the trained scikit-learn pipeline.
    Only approved input features are accepted; final exam marks are never an input.
    """
    model = load_model()

    input_row = {
        "previous_exam_marks": float(previous_exam_marks),
        "attendance_percentage": float(attendance_percentage),
        "assignment_marks": float(assignment_marks),
        "study_hours_per_week": float(study_hours_per_week),
        "course_domain": _infer_course_domain(course_domain),
    }

    for k in ("previous_exam_marks", "attendance_percentage", "assignment_marks", "study_hours_per_week"):
        if not math.isfinite(input_row[k]):
            raise ValueError(f"{k} must be a finite numeric value.")

    if not (0.0 <= input_row["previous_exam_marks"] <= 100.0):
        raise ValueError("previous_exam_marks must be between 0 and 100.")
    if not (0.0 <= input_row["attendance_percentage"] <= 100.0):
        raise ValueError("attendance_percentage must be between 0 and 100.")
    if not (0.0 <= input_row["assignment_marks"] <= 100.0):
        raise ValueError("assignment_marks must be between 0 and 100.")
    if not (0.0 <= input_row["study_hours_per_week"] <= 168.0):
        raise ValueError("study_hours_per_week must be between 0 and 168.")

    expected_cols = list(getattr(model, "feature_names_in_", FEATURE_COLUMNS))
    features_df = pd.DataFrame([{c: input_row[c] for c in expected_cols}], columns=expected_cols)
    raw_prediction = float(model.predict(features_df)[0])
    return round(float(np.clip(raw_prediction, 0.0, 100.0)), 2)


def predict_student_details(student_dict):
    """
    Predict final exam marks from an authorized student dictionary after validating
    that all required academic inputs exist.
    """
    required = (
        "previous_exam_marks",
        "attendance_percentage",
        "assignment_marks",
        "study_hours_per_week",
    )
    missing = [k for k in required if student_dict.get(k) is None or student_dict.get(k) == ""]
    if missing:
        raise ValueError(f"Insufficient academic data for prediction (missing: {', '.join(missing)}).")

    course_hint = student_dict.get("course") or student_dict.get("class_name") or ""
    predicted_marks = predict_final_marks(
        previous_exam_marks=student_dict["previous_exam_marks"],
        attendance_percentage=student_dict["attendance_percentage"],
        assignment_marks=student_dict["assignment_marks"],
        study_hours_per_week=student_dict["study_hours_per_week"],
        course_domain=course_hint,
    )
    metadata = load_metadata()
    return {
        "predicted_final_marks": predicted_marks,
        "selected_model": metadata.get("selected_model", "Trained Pipeline"),
        "model_version": get_active_model_version(),
        "is_synthetic_demo": bool(metadata.get("is_synthetic_demo", False)),
        "dataset_source": metadata.get("data_source", ""),
    }


def _field_get(record, key, default=None):
    """Safely read a column or attribute from sqlite3.Row or dict."""
    if record is None:
        return default
    if isinstance(record, dict):
        return record.get(key, default)
    try:
        return record[key]
    except (KeyError, IndexError):
        return default


def is_saved_prediction_current(prediction_row, student_row, active_version=None):
    """
    Verify that a saved prediction row matches BOTH the active model version
    and the student's current academic input metrics.
    """
    if prediction_row is None or student_row is None:
        return False
    expected_version = active_version or get_active_model_version()
    saved_version = str(_field_get(prediction_row, "model_version", "") or "").strip()
    if saved_version != expected_version:
        return False

    numeric_cols = (
        "previous_exam_marks",
        "attendance_percentage",
        "assignment_marks",
        "study_hours_per_week",
    )
    for col in numeric_cols:
        s_val = _field_get(student_row, col)
        p_val = _field_get(prediction_row, col)
        if s_val is None or p_val is None:
            return False
        try:
            if abs(float(s_val) - float(p_val)) > 1e-6:
                return False
        except (TypeError, ValueError):
            return False
    return True


def resolve_current_prediction(student, saved_prediction=None, request_cache=None):
    """
    Centralized prediction resolver used by all EduPredict portals, chatbot,
    and analytics routes.

    Reuses a saved prediction row when its model_version and input features match
    the active UCI model and current student metrics; otherwise runs model
    inference once (memoized in request_cache when supplied).
    """
    record_id = _field_get(student, "id")
    active_version = get_active_model_version()
    cache_key = (record_id, active_version) if record_id is not None else None
    if request_cache is not None and cache_key in request_cache:
        return request_cache[cache_key]

    if is_saved_prediction_current(saved_prediction, student, active_version):
        score = round(float(_field_get(saved_prediction, "predicted_final_marks")), 2)
        model_name = _field_get(saved_prediction, "model_name") or load_metadata().get("selected_model", "Linear Regression")
        status = _field_get(saved_prediction, "performance_status") or classify_performance_status(score)
        resolved = {
            "id": _field_get(saved_prediction, "id"),
            "student_record_id": record_id,
            "student_id": _field_get(student, "student_id", ""),
            "student_name": _field_get(student, "student_name", ""),
            "previous_exam_marks": float(_field_get(student, "previous_exam_marks")),
            "attendance_percentage": float(_field_get(student, "attendance_percentage")),
            "assignment_marks": float(_field_get(student, "assignment_marks")),
            "study_hours_per_week": float(_field_get(student, "study_hours_per_week")),
            "predicted_final_marks": score,
            "score": score,
            "performance_status": status,
            "model_name": model_name,
            "model_version": active_version,
            "predicted_at": _field_get(saved_prediction, "predicted_at") or "Saved (Current Model)",
            "prediction_label": f"Trained {model_name} (UCI Student Performance)",
            "explanation": explain_student_prediction(student, score),
            "available": True,
            "reason": None,
            "source": "saved_current",
        }
        if request_cache is not None and cache_key is not None:
            request_cache[cache_key] = resolved
        return resolved

    required_fields = (
        "previous_exam_marks",
        "attendance_percentage",
        "assignment_marks",
        "study_hours_per_week",
    )
    missing = [f for f in required_fields if _field_get(student, f) is None or _field_get(student, f) == ""]
    if missing:
        resolved = {
            "id": None,
            "student_record_id": record_id,
            "student_id": _field_get(student, "student_id", ""),
            "student_name": _field_get(student, "student_name", ""),
            "predicted_final_marks": None,
            "score": None,
            "performance_status": "Insufficient Data",
            "model_name": "Insufficient Data",
            "model_version": active_version,
            "predicted_at": None,
            "prediction_label": "Prediction Unavailable",
            "available": False,
            "reason": f"Missing required academic metrics: {', '.join(missing)}.",
            "source": "unavailable",
        }
        if request_cache is not None and cache_key is not None:
            request_cache[cache_key] = resolved
        return resolved

    try:
        res = predict_student_details(
            {
                "previous_exam_marks": _field_get(student, "previous_exam_marks"),
                "attendance_percentage": _field_get(student, "attendance_percentage"),
                "assignment_marks": _field_get(student, "assignment_marks"),
                "study_hours_per_week": _field_get(student, "study_hours_per_week"),
                "course": _field_get(student, "course", "") or "",
                "class_name": _field_get(student, "class_name", "") or "",
            }
        )
        score = float(res["predicted_final_marks"])
        model_name = res.get("selected_model", "Trained Model")
        resolved = {
            "id": None,
            "student_record_id": record_id,
            "student_id": _field_get(student, "student_id", ""),
            "student_name": _field_get(student, "student_name", ""),
            "previous_exam_marks": float(_field_get(student, "previous_exam_marks")),
            "attendance_percentage": float(_field_get(student, "attendance_percentage")),
            "assignment_marks": float(_field_get(student, "assignment_marks")),
            "study_hours_per_week": float(_field_get(student, "study_hours_per_week")),
            "predicted_final_marks": score,
            "score": score,
            "performance_status": classify_performance_status(score),
            "model_name": model_name,
            "model_version": res.get("model_version", active_version),
            "predicted_at": "Live (Current UCI Model)",
            "prediction_label": f"Trained {model_name} (UCI Student Performance)",
            "explanation": explain_student_prediction(student, score),
            "available": True,
            "reason": None,
            "source": "live_current",
        }
    except Exception as exc:
        resolved = {
            "id": None,
            "student_record_id": record_id,
            "student_id": _field_get(student, "student_id", ""),
            "student_name": _field_get(student, "student_name", ""),
            "predicted_final_marks": None,
            "score": None,
            "performance_status": "Model Unavailable",
            "model_name": "Model Unavailable",
            "model_version": active_version,
            "predicted_at": None,
            "prediction_label": "Prediction Unavailable",
            "available": False,
            "reason": str(exc),
            "source": "unavailable",
        }

    if request_cache is not None and cache_key is not None:
        request_cache[cache_key] = resolved
    return resolved


def resolve_current_predictions_map(students, saved_current_map=None, request_cache=None):
    """
    Resolve current-model predictions for a sequence of students keyed by student record ID.
    Only entries with available=True are included in the returned dictionary.
    """
    saved_map = saved_current_map or {}
    resolved_map = {}
    for student in students:
        sid = _field_get(student, "id")
        if sid is None:
            continue
        res = resolve_current_prediction(
            student,
            saved_prediction=saved_map.get(sid),
            request_cache=request_cache,
        )
        if res.get("available"):
            resolved_map[sid] = res
    return resolved_map


def _run_sample_predictions():
    """Verify predictions across sample profiles and authorized SQLite test query."""
    metadata = load_metadata()
    print("Loaded Model:", metadata.get("selected_model", "Unknown"))
    print("Data Source :", metadata.get("data_source", "Unknown"))
    print("Synthetic   :", metadata.get("is_synthetic_demo", False))
    print("-" * 72)

    if os.path.exists(DB_PATH):
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT student_id, student_name, class_name, course, previous_exam_marks,
                   attendance_percentage, assignment_marks, study_hours_per_week
            FROM students
            ORDER BY id ASC
            """
        ).fetchall()
        conn.close()

        for row in rows:
            res = predict_student_details(dict(row))
            print(
                f"  {row['student_id']} ({row['student_name']:<14}) -> "
                f"Predicted Final Marks: {res['predicted_final_marks']}/100 ({res['selected_model']})"
            )


if __name__ == "__main__":
    _run_sample_predictions()
