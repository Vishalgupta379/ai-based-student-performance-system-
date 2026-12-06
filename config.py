"""
Environment-separated configuration classes for EduPredict.
"""

from datetime import timedelta
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


_DOTENV_LOADED_VALUES = {}


def _read_dotenv_raw(dotenv_path=None):
    """Parse key=value pairs from .env without mutating os.environ."""
    path = dotenv_path or os.path.join(BASE_DIR, ".env")
    if not os.path.isfile(path):
        return {}
    parsed = {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[len("export "):].strip()
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                    value = value[1:-1]
                if key:
                    parsed[key] = value
    except OSError:
        pass
    return parsed


def load_dotenv_file(dotenv_path=None):
    """Load key=value pairs from .env without requiring external dependencies."""
    loaded = _read_dotenv_raw(dotenv_path=dotenv_path)
    for key, value in loaded.items():
        if key not in os.environ:
            os.environ[key] = value
            _DOTENV_LOADED_VALUES[key] = value
    return loaded


def get_env_setting(key, default=""):
    """Read an environment variable, auto-refreshing if .env was updated since startup."""
    fresh = _read_dotenv_raw()
    env_val = os.environ.get(key)
    if env_val is not None:
        # Refresh only when os.environ holds a previously .env-loaded value (keeps monkeypatch/shell overrides intact)
        if key in _DOTENV_LOADED_VALUES and env_val == _DOTENV_LOADED_VALUES[key] and key in fresh:
            new_val = fresh[key]
            if new_val != env_val:
                os.environ[key] = new_val
                _DOTENV_LOADED_VALUES[key] = new_val
            return new_val.strip()
        return str(env_val).strip()

    if key in fresh:
        _DOTENV_LOADED_VALUES[key] = fresh[key]
        os.environ[key] = fresh[key]
        return fresh[key].strip()
    return str(default or "").strip()


load_dotenv_file()


def _as_bool(value, default=False):
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def resolve_path_from_base(raw_path, default_filename):
    """Resolve an explicit or relative filesystem path strictly against BASE_DIR."""
    candidate = str(raw_path or "").strip()
    if not candidate:
        return os.path.abspath(os.path.join(BASE_DIR, default_filename))
    expanded = os.path.expanduser(candidate)
    if not os.path.isabs(expanded):
        expanded = os.path.join(BASE_DIR, expanded)
    return os.path.abspath(expanded)


def resolve_db_path(raw_path=None):
    """Resolve EDUPREDICT_DB_PATH (defaulting to BASE_DIR/student_performance.db) relative to BASE_DIR."""
    candidate = os.environ.get("EDUPREDICT_DB_PATH", "") if raw_path is None else raw_path
    return resolve_path_from_base(candidate, "student_performance.db")


class BaseConfig:
    """Shared baseline configuration across environments."""

    BASE_DIR = BASE_DIR
    DB_PATH = resolve_db_path()
    BACKUP_DIR = resolve_path_from_base(
        os.environ.get("EDUPREDICT_BACKUP_DIR", ""),
        os.path.join("data", "backups"),
    )
    TEMPLATE_FOLDER = os.path.join(BASE_DIR, "templates")
    STATIC_FOLDER = os.path.join(BASE_DIR, "static")

    CSRF_ENABLED = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _as_bool(os.environ.get("FLASK_HTTPS"), default=False)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024  # 2 MB defensive request payload cap
    TEMPLATES_AUTO_RELOAD = False
    DEBUG = False
    TESTING = False
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-key-change-in-production")

    HOST = os.environ.get("EDUPREDICT_HOST", "127.0.0.1")
    PORT = int(os.environ.get("PORT", os.environ.get("EDUPREDICT_PORT", "5001")))


class DevelopmentConfig(BaseConfig):
    """Local development settings."""

    ENV_NAME = "development"
    DEBUG = _as_bool(os.environ.get("FLASK_DEBUG"), default=False)
    TEMPLATES_AUTO_RELOAD = True


class ProductionConfig(BaseConfig):
    """Hardened production settings (debug disabled, strict secret checks)."""

    ENV_NAME = "production"
    DEBUG = False
    TESTING = False
    TEMPLATES_AUTO_RELOAD = False
    SESSION_COOKIE_SECURE = _as_bool(os.environ.get("FLASK_HTTPS"), default=True)

    @classmethod
    def validate(cls):
        key = os.environ.get("SECRET_KEY", "").strip()
        if not key or key == "dev-secret-key-change-in-production" or len(key) < 24:
            if not _as_bool(os.environ.get("EDUPREDICT_ALLOW_WEAK_SECRET"), default=False):
                raise RuntimeError(
                    "Production startup blocked: configure a strong SECRET_KEY environment variable (>= 24 characters)."
                )


class TestingConfig(BaseConfig):
    """Automated verification settings."""

    ENV_NAME = "testing"
    TESTING = True
    DEBUG = False


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "dev": DevelopmentConfig,
    "production": ProductionConfig,
    "prod": ProductionConfig,
    "testing": TestingConfig,
    "test": TestingConfig,
}


def get_config(env_name=None):
    """Resolve configuration class from explicit argument or FLASK_ENV / EDUPREDICT_ENV."""
    raw = (
        env_name
        or os.environ.get("EDUPREDICT_ENV")
        or os.environ.get("FLASK_ENV")
        or "development"
    )
    return CONFIG_MAP.get(str(raw).strip().lower(), DevelopmentConfig)
