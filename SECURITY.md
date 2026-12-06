# EduPredict — Security Architecture & Hardening Controls

## 1. Authentication & Password Management

* **Password Hashing:** All account credentials are stored as Werkzeug `pbkdf2:sha256` salted hashes (`hash_password()` / `check_password_hash()`). Plaintext passwords and hashes are never rendered in HTML or JSON responses.
* **First-Login Enforcement:** Administrator-issued temporary passwords set `must_change_password = 1`, trapping sessions in `/change-password` inside `@login_required` until updated.
* **Active Account Enforcement:** Deactivating either a `users` account or a linked `students` record invalidates the active session on the next request.

## 2. Role-Based Access Control (RBAC)

Backend authorization is enforced on every read, write, and API route regardless of UI visibility:
* **Admin:** Institution-wide read/write management, user accounts, course/subject setup, cohort predictions.
* **Teacher:** Scoped strictly via `teacher_students` and `teacher_subjects`. Cross-student IDOR via `/students/<id>`, `/analytics?compare_id=...`, `/predict`, `/teacher/marks`, `/teacher/assignments`, `/teacher/attendance`, `/simulator`, or `/chatbot` returns HTTP `403`.
* **Student:** Strictly isolated to `session["student_record_id"]`; denied access to other students and teacher/admin routes (`403`).
* **Parent:** Strictly isolated via `parent_students` (`_resolve_parent_child()`, `can_access_student()`); requesting unlinked children returns `403`.

## 3. CSRF, Session & HTTP Hardening

* **CSRF Protection:** `before_request` validates `csrf_token` (form field) or `X-CSRFToken` header using constant-time `hmac.compare_digest` across all POST endpoints. Invalid tokens return HTTP `403`.
* **API Auth Responses:** Unauthenticated requests to `/api/*` return HTTP `401` JSON rather than browser redirects.
* **Cookie Flags:** `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = "Lax"`, `SESSION_COOKIE_SECURE = True` in `ProductionConfig` (`FLASK_HTTPS=true`), and 8-hour `PERMANENT_SESSION_LIFETIME`.
* **Security Headers:** Every response includes `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, and `Referrer-Policy: strict-origin-when-cross-origin`.
* **Production Secret Gate:** `ProductionConfig.validate()` blocks startup when `SECRET_KEY` is missing, weak (`< 24` chars), or equal to the development fallback.
* **SQL Injection Defense:** All database queries use parameterized `?` SQL placeholders (`ORDER BY` / table references are fixed in code).
* **Error Handling:** 404/500 handlers log exceptions server-side and never return stack traces to clients.
