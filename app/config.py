import os


def _env_bool(name, default=True):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in {'0', 'false', 'no', 'off'}


class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret')
    base_dir = os.path.abspath(os.path.dirname(__file__))
    project_root = os.path.abspath(os.path.join(base_dir, os.pardir))
    db_path = os.path.join(project_root, 'instance', 'app.db')
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL', f'sqlite:///{db_path}')
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    K8S_API_SERVER = os.environ.get('K8S_API_SERVER')
    K8S_TOKEN = os.environ.get('K8S_TOKEN')
    K8S_CA_CERT = os.environ.get('K8S_CA_CERT')
    K8S_VERIFY_SSL = _env_bool('K8S_VERIFY_SSL', True)
    K8S_DEFAULT_NAMESPACE = os.environ.get('K8S_DEFAULT_NAMESPACE', 'default')

    # 文件浏览器配置
    FILE_BROWSER_ROOT = os.environ.get('FILE_BROWSER_ROOT', '/mnt/shared')
