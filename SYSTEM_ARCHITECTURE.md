# EduPredict — System Architecture

## 1. Architectural Layers

1. **Configuration & Runtime Layer ([config.py](config.py), [wsgi.py](wsgi.py)):**
   * Separates `DevelopmentConfig`, `ProductionConfig`, and `TestingConfig`.
   * Exposes `wsgi:application` with `/health` operational readiness checks.
2. **Web Controller & RBAC Layer ([app.py](app.py)):**
   * Blueprint-free modular Flask router enforcing `@login_required`, `@roles_required`, `can_access_student()`, CSRF verification, and HTTP security headers.
   * Uses `flask.g` request-scoped memoization (`_prediction_cache`, `_logged_in_student_row`) to eliminate duplicate per-request inference and queries.
3. **Authoritative Data & Synchronization Layer ([database.py](database.py), [student_performance.db](student_performance.db)):**
   * **SQLite Runtime (`sqlite3`)** with `PRAGMA foreign_keys = ON`, `busy_timeout = 5000`, `O(1)` bulk cohort loaders (`get_bulk_student_exam_histories()`, `get_bulk_student_subject_summaries()`), and single-connection portal loader (`get_student_portal_bundle()`).
   * **Transactional Synchronization:**
     * `upsert_attendance_record()` -> cumulative weighted `SUM(classes_attended) * 100.0 / SUM(total_classes)` -> `students.attendance_percentage`.
     * `upsert_subject_mark()` -> latest `exam_order` subject average -> `students.previous_exam_marks`.
     * `add_or_update_assignment()` / `submit_student_assignment()` -> syncs `assignments`, `assignment_submissions`, and `students.assignment_marks`.
     * `update_student()` -> syncs `users.full_name` / `users.email` while locking detail-derived summary columns against forged manual overrides (`reconcile_student_academic_summaries()`).
4. **Machine Learning & Versioning Engine ([models/predict.py](models/predict.py)):**
   * Loads `models/student_performance_model.pkl` once at startup (scikit-learn preprocessing + **Linear Regression** trained on 870 clean records from **UCI Student Performance Dataset ID 320**: Holdout Test `MAE = 3.5045`, `RMSE = 4.4588`, `R² = 0.9178`).
   * Versions saved predictions via `predictions.model_version` (`get_active_model_version()`), preserving legacy rows (`legacy-2026-11-25`) while ensuring live dashboards, teacher/parent portals, analytics, and chatbot never display stale predictions as current.
5. **Advisory & Simulation Engines ([simulator.py](simulator.py), [chatbot.py](chatbot.py), [analytics.py](analytics.py), [attendance_calculator.py](attendance_calculator.py)):**
   * Non-mutating What-If predictions and inverse target-score solving (`course_domain`-consistent), rule-based early warnings & study plans, exact attendance shortage math, and SQLite-grounded chatbot responses.
