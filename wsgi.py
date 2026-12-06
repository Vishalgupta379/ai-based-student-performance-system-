"""
Production WSGI entrypoint for EduPredict.

Recommended production servers:
  gunicorn --workers 2 --threads 4 --bind 127.0.0.1:5001 wsgi:application
  waitress-serve --host=127.0.0.1 --port=5001 wsgi:application
"""

import os
from wsgiref.simple_server import make_server

from app import app as application


def _is_production_env():
    env_name = str(
        application.config.get("ENV_NAME")
        or os.environ.get("EDUPREDICT_ENV")
        or os.environ.get("FLASK_ENV")
        or "development"
    ).strip().lower()
    return env_name in ("production", "prod")


def _serve_with_gunicorn(host, port):
    """Run application via Gunicorn programmatically on POSIX platforms."""
    if os.name == "nt":
        return False
    try:
        from gunicorn.app.base import BaseApplication  # type: ignore
    except ImportError:
        return False

    class _EduPredictGunicornApp(BaseApplication):
        def __init__(self, flask_app, options=None):
            self.options = options or {}
            self.flask_app = flask_app
            super().__init__()

        def load_config(self):
            for key, value in self.options.items():
                if key in self.cfg.settings and value is not None:
                    self.cfg.set(key.lower(), value)

        def load(self):
            return self.flask_app

    options = {
        "bind": f"{host}:{port}",
        "workers": int(os.environ.get("EDUPREDICT_WORKERS", "2")),
        "threads": int(os.environ.get("EDUPREDICT_THREADS", "4")),
    }
    application.logger.info(
        "Starting Gunicorn WSGI server on http://%s:%s (env=%s)",
        host,
        port,
        application.config.get("ENV_NAME", "production"),
    )
    _EduPredictGunicornApp(application, options).run()
    return True


def serve():
    """Run EduPredict via Waitress or Gunicorn in production (stdlib wsgiref in dev only)."""
    host = os.environ.get("EDUPREDICT_HOST", application.config.get("HOST", "127.0.0.1"))
    port = int(os.environ.get("PORT", os.environ.get("EDUPREDICT_PORT", application.config.get("PORT", 5001))))

    try:
        from waitress import serve as waitress_serve  # type: ignore

        application.logger.info(
            "Starting Waitress WSGI server on http://%s:%s (env=%s)",
            host,
            port,
            application.config.get("ENV_NAME", "production"),
        )
        waitress_serve(application, host=host, port=port, threads=4)
        return
    except ImportError:
        pass

    if _serve_with_gunicorn(host, port):
        return

    if _is_production_env():
        raise RuntimeError(
            "Production startup blocked: neither 'waitress' nor 'gunicorn' is available. "
            "Install production dependencies (pip install -r requirements-prod.txt); "
            "stdlib wsgiref fallback is disabled in production."
        )

    application.logger.warning(
        "Waitress/Gunicorn not installed; starting local development wsgiref server on http://%s:%s (env=%s)",
        host,
        port,
        application.config.get("ENV_NAME", "development"),
    )
    with make_server(host, port, application) as httpd:
        httpd.serve_forever()


if __name__ == "__main__":
    serve()
