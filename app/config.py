import os


def _env_bool(name, default=True):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in {'0', 'false', 'no', 'off'}


def _build_db_uri():
    """Prefer MySQL for production, keep SQLite for local fallback."""
    database_url = os.environ.get('DATABASE_URL')
    if database_url:
        return database_url

    db_host = os.environ.get('MYSQL_HOST', '').strip()
    if db_host:
        db_port = os.environ.get('MYSQL_PORT', '3306')
        db_user = os.environ.get('MYSQL_USER', 'root')
        db_password = os.environ.get('MYSQL_PASSWORD', '')
        db_name = os.environ.get('MYSQL_DATABASE', 'flask_ops')
        return f'mysql+pymysql://{db_user}:{db_password}@{db_host}:{db_port}/{db_name}?charset=utf8mb4'

    base_dir = os.path.abspath(os.path.dirname(__file__))
    project_root = os.path.abspath(os.path.join(base_dir, os.pardir))
    instance_dir = os.path.join(project_root, 'instance')
    os.makedirs(instance_dir, exist_ok=True)
    db_path = os.path.join(instance_dir, 'app.db')
    return f'sqlite:///{db_path}'


def _env_list(name):
    raw = os.environ.get(name, '')
    if not raw:
        return []
    return [item.strip() for item in raw.split(',') if item.strip()]


def _default_directory_health_paths():
    if os.name == 'nt':
        return [r'C:\Windows', r'C:\Users', r'C:\ProgramData']
    # Avoid scanning "/" by default to keep dashboard responsive.
    return ['/etc', '/var/log', '/home']


def _default_directory_health_roots():
    if os.name == 'nt':
        return [r'C:\\']
    return ['/']


class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')
    SECRET_ENCRYPTION_KEY = os.environ.get('SECRET_ENCRYPTION_KEY')

    SQLALCHEMY_DATABASE_URI = _build_db_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Use pool options only for non-SQLite engines.
    SQLALCHEMY_ENGINE_OPTIONS = {}
    if not SQLALCHEMY_DATABASE_URI.startswith('sqlite'):
        SQLALCHEMY_ENGINE_OPTIONS = {
            'pool_size': int(os.environ.get('DB_POOL_SIZE', 10)),
            'max_overflow': int(os.environ.get('DB_MAX_OVERFLOW', 20)),
            'pool_timeout': int(os.environ.get('DB_POOL_TIMEOUT', 30)),
            'pool_recycle': int(os.environ.get('DB_POOL_RECYCLE', 3600)),
            'pool_pre_ping': True,
        }

    # JWT
    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY', 'jwt-secret-key-change-in-production')
    JWT_ACCESS_TOKEN_EXPIRES = int(os.environ.get('JWT_ACCESS_TOKEN_EXPIRES', 1800))
    JWT_REFRESH_TOKEN_EXPIRES = int(os.environ.get('JWT_REFRESH_TOKEN_EXPIRES', 86400))

    # Kubernetes
    K8S_API_SERVER = os.environ.get('K8S_API_SERVER')
    K8S_TOKEN = os.environ.get('K8S_TOKEN')
    K8S_CA_CERT = os.environ.get('K8S_CA_CERT')
    K8S_VERIFY_SSL = _env_bool('K8S_VERIFY_SSL', True)
    K8S_DEFAULT_NAMESPACE = os.environ.get('K8S_DEFAULT_NAMESPACE', 'default')

    # File browser
    FILE_BROWSER_ROOT = os.environ.get('FILE_BROWSER_ROOT', '/mnt/shared')
    FILE_READ_MAX_BYTES = int(os.environ.get('FILE_READ_MAX_BYTES', 1024 * 1024))
    FILE_PREVIEW_MAX_BYTES = int(os.environ.get('FILE_PREVIEW_MAX_BYTES', FILE_READ_MAX_BYTES))
    FILE_UPLOAD_MAX_BYTES = int(os.environ.get('FILE_UPLOAD_MAX_BYTES', 10 * 1024 * 1024))
    DIRECTORY_HEALTH_PATHS = _env_list('DIRECTORY_HEALTH_PATHS') or _default_directory_health_paths()
    DIRECTORY_HEALTH_ALLOWED_ROOTS = (
        _env_list('DIRECTORY_HEALTH_ALLOWED_ROOTS') or _default_directory_health_roots()
    )
    DIRECTORY_HEALTH_MAX_ENTRIES = int(os.environ.get('DIRECTORY_HEALTH_MAX_ENTRIES', 5000))

    # Monitoring and retention
    METRICS_COLLECTION_INTERVAL = int(os.environ.get('METRICS_COLLECTION_INTERVAL', 30))
    METRICS_RETENTION_DAYS = int(os.environ.get('METRICS_RETENTION_DAYS', 30))
    METRICS_AGG_RETENTION_DAYS = int(os.environ.get('METRICS_AGG_RETENTION_DAYS', 180))
    AUDIT_LOG_RETENTION_DAYS = int(os.environ.get('AUDIT_LOG_RETENTION_DAYS', 180))
    APP_LOG_RETENTION_DAYS = int(os.environ.get('APP_LOG_RETENTION_DAYS', 90))

    # Default alert thresholds
    DEFAULT_CPU_THRESHOLD = float(os.environ.get('DEFAULT_CPU_THRESHOLD', 80))
    DEFAULT_MEMORY_THRESHOLD = float(os.environ.get('DEFAULT_MEMORY_THRESHOLD', 90))
    DEFAULT_DISK_THRESHOLD = float(os.environ.get('DEFAULT_DISK_THRESHOLD', 85))
    ALERT_DURATION_THRESHOLD = int(os.environ.get('ALERT_DURATION_THRESHOLD', 180))

    # Session
    SESSION_TYPE = 'filesystem'
    PERMANENT_SESSION_LIFETIME = int(os.environ.get('PERMANENT_SESSION_LIFETIME', 3600))

    # Password policy
    PASSWORD_MIN_LENGTH = int(os.environ.get('PASSWORD_MIN_LENGTH', 8))
    PASSWORD_REQUIRE_UPPERCASE = _env_bool('PASSWORD_REQUIRE_UPPERCASE', True)
    PASSWORD_REQUIRE_LOWERCASE = _env_bool('PASSWORD_REQUIRE_LOWERCASE', True)
    PASSWORD_REQUIRE_DIGIT = _env_bool('PASSWORD_REQUIRE_DIGIT', True)
    PASSWORD_REQUIRE_SPECIAL = _env_bool('PASSWORD_REQUIRE_SPECIAL', False)

    # Terminal and command risk filtering
    RISK_COMMANDS = [
        'rm -rf',
        'rm -rf /',
        'delete namespace',
        'drop database',
        'truncate table',
        'shutdown',
        'reboot',
        'init 0',
        'init 6',
        'kill -9',
        'dd if=',
        'mkfs',
        'fdisk',
        'parted',
    ]

    # Cache
    CACHE_TYPE = os.environ.get('CACHE_TYPE', 'simple')
    CACHE_DEFAULT_TIMEOUT = int(os.environ.get('CACHE_DEFAULT_TIMEOUT', 300))
    WECOM_REQUEST_TIMEOUT = int(os.environ.get('WECOM_REQUEST_TIMEOUT', 5))
    HOST_CONNECTIVITY_SCAN_MAX_WORKERS = int(os.environ.get('HOST_CONNECTIVITY_SCAN_MAX_WORKERS', 20))
    HOST_METRICS_POLLER_ENABLED = _env_bool('HOST_METRICS_POLLER_ENABLED', True)
    HOST_METRICS_POLLER_INTERVAL_SECONDS = int(os.environ.get('HOST_METRICS_POLLER_INTERVAL_SECONDS', 300))
    HOST_METRICS_POLLER_IDLE_CHECK_SECONDS = int(os.environ.get('HOST_METRICS_POLLER_IDLE_CHECK_SECONDS', 5))
    HOST_METRICS_POLLER_SCHEDULER_ENABLED = _env_bool('HOST_METRICS_POLLER_SCHEDULER_ENABLED', True)
    HOST_METRICS_POLLER_SSH_TIMEOUT = int(os.environ.get('HOST_METRICS_POLLER_SSH_TIMEOUT', 5))
    HOST_METRICS_POLLER_MAX_WORKERS = int(os.environ.get('HOST_METRICS_POLLER_MAX_WORKERS', 10))


class DevelopmentConfig(Config):
    DEBUG = True
    TESTING = False


class ProductionConfig(Config):
    DEBUG = False
    TESTING = False


class TestingConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    SQLALCHEMY_ENGINE_OPTIONS = {}


config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig,
}
