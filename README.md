# EduPredict — Academic Analytics & Performance Prediction Platform

EduPredict is a role-based academic management and AI marks prediction web application built with **Python Flask**, **SQLite**, **scikit-learn**, **Bootstrap 5**, and **Chart.js**.

---

## Core Portals & Features

* **Admin Portal (`/admin/*`):** Institution KPIs, active cohort stats, student/teacher/parent directory, marks & attendance entry, subject/course setup, cohort early warnings, analytics comparison, What-If simulator, and user account management (temp password resets).
* **Teacher Portal (`/teacher/*`):** Scoped to assigned students and subjects — student directory, examination marks entry/updates, monthly attendance tracking, assignment creation/grading, subject analysis, performance alerts, and grounded chatbot.
* **Student Portal (`/student/*`):**
  * `My Dashboard` (`/student/dashboard`): Reconciled exam, assignment, attendance KPIs & live UCI prediction.
  * `My Academic Progress` (`/student/progress`): Multi-exam trends and term delta.
  * `Subject Analysis` (`/student/subjects`): Subject averages vs. active class averages.
  * `AI Marks Prediction` (`/student/prediction`): Trained Linear Regression forecast (`model_version`-tracked) with driver explanation and history.
  * `What-If Performance Simulator` (`/student/simulator`): Non-mutating scenario & target-score solver.
  * `AI Academic Chatbot` (`/student/chatbot`): Privacy-enforced assistant grounded in SQLite snapshots & simulator calculations.
  * `Attendance & Assignments` (`/student/attendance`): Monthly attendance log, coursework status, and assignment submission.
  * `Attendance Shortage Calculator` (`/student/attendance-calculator`): Official 1-decimal & exact 2-decimal attendance ratios, recovery classes required, and allowable absences.
* **Parent Portal (`/parent/*`):** Linked-child progress, marks, assignments, monthly attendance, study recommendations, and early warnings.

---

## Project Structure

```text
├── app.py                           # Flask application, RBAC decorators, portal routes & APIs
├── config.py                        # Development, Production & Testing config separation
├── wsgi.py                          # Production WSGI application entrypoint
├── database.py                      # SQLite schema, idempotent migrations, sync & bulk queries
├── db_backup_restore.py             # Online SQLite backup, integrity verification & atomic restore CLI
├── analytics.py                     # Early warnings, study recommendations & correlation helpers
├── attendance_calculator.py         # Attendance shortage, recovery & what-if math engine
├── chatbot.py                       # Grounded role-scoped chatbot & class summary engine
├── simulator.py                     # What-If prediction & inverse target-score solver
├── train_model.py                   # Offline UCI Student Performance ID 320 training script
├── models/
│   ├── predict.py                   # Centralized ML inference, versioning & driver explanation
│   ├── student_performance_model.pkl# Saved scikit-learn Linear Regression pipeline
│   └── model_metadata.json          # Model lineage, preprocessing & holdout test metrics
├── schema_postgres.sql              # Synchronized PostgreSQL schema blueprint (non-runtime)
├── student_performance.db           # Active SQLite database
├── static/                          # CSS and JavaScript assets
└── templates/                       # Jinja2 portal templates (admin, teacher, student, parent)
```

---

## Documentation Index

* [INSTALLATION.md](INSTALLATION.md) — Local environment setup & quick start
* [DEPLOYMENT.md](DEPLOYMENT.md) — Production WSGI setup & environment variables
* [DATABASE_BACKUP_AND_RESTORE.md](DATABASE_BACKUP_AND_RESTORE.md) — Backup, verification & safe recovery workflow
* [SECURITY.md](SECURITY.md) — Authentication, RBAC, CSRF, session & API security controls
* [SYSTEM_ARCHITECTURE.md](SYSTEM_ARCHITECTURE.md) — Data model, synchronization guarantees & ML pipeline
