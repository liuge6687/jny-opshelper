# -*- coding: utf-8 -*-
"""
Flask 智能运维平台 - 增强版配置
支持 MySQL 数据库、多角色权限、监控告警
"""

import os


def _env_bool(name, default=True):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in {'0', 'false', 'no', 'off'}


class Config:
    """基础配置"""
    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')
    base_dir = os.path.abspath(os.path.dirname(__file__))
    project_root = os.path.abspath(os.path.join(base_dir, os.pardir))
    
    # ============ 数据库配置 ============
    # 默认使用 SQLite，如果设置了 MYSQL_HOST 则使用 MySQL
    db_host = os.environ.get('MYSQL_HOST', '')
    db_port = os.environ.get('MYSQL_PORT', '3306')
    db_user = os.environ.get('MYSQL_USER', 'root')
    db_password = os.environ.get('MYSQL_PASSWORD', '')
    db_name = os.environ.get('MYSQL_DATABASE', 'flask_ops')
    
    # 根据是否配置 MySQL 自动选择数据库
    if db_host:
        # 使用 MySQL
        SQLALCHEMY_DATABASE_URI = os.environ.get(
            'DATABASE_URL',
            f'mysql+pymysql://{db_user}:{db_password}@{db_host}:{db_port}/{db_name}?charset=utf8mb4'
        )
    else:
        # 使用 SQLite（开发默认）
        instance_dir = os.path.join(project_root, 'instance')
        os.makedirs(instance_dir, exist_ok=True)
        db_path = os.path.join(instance_dir, 'app.db')
        SQLALCHEMY_DATABASE_URI = f'sqlite:///{db_path}'
    
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # 数据库连接池配置 (支持50并发用户)
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_size': 10,           # 连接池大小
        'max_overflow': 20,        # 额外连接数
        'pool_timeout': 30,         # 连接超时
        'pool_recycle': 3600,       # 连接回收时间
    }
    
    # ============ JWT 配置 ============
    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY', 'jwt-secret-key-change-in-production')
    JWT_ACCESS_TOKEN_EXPIRES = 1800  # 30分钟
    JWT_REFRESH_TOKEN_EXPIRES = 86400  # 24小时
    
    # ============ Kubernetes 配置 ============
    K8S_API_SERVER = os.environ.get('K8S_API_SERVER')
    K8S_TOKEN = os.environ.get('K8S_TOKEN')
    K8S_CA_CERT = os.environ.get('K8S_CA_CERT')
    K8S_VERIFY_SSL = _env_bool('K8S_VERIFY_SSL', True)
    K8S_DEFAULT_NAMESPACE = os.environ.get('K8S_DEFAULT_NAMESPACE', 'default')
    
    # 文件浏览器配置
    FILE_BROWSER_ROOT = os.environ.get('FILE_BROWSER_ROOT', '/mnt/shared')
    
    # ============ 监控与告警配置 ============
    # 监控数据采集间隔 (秒)
    METRICS_COLLECTION_INTERVAL = 30
    
    # 监控数据保留周期 (天)
    METRICS_RETENTION_DAYS = 30
    
    # 审计日志保留周期 (天)
    AUDIT_LOG_RETENTION_DAYS = 90
    
    # 默认告警阈值
    DEFAULT_CPU_THRESHOLD = 80       # CPU 使用率 > 80% 告警
    DEFAULT_MEMORY_THRESHOLD = 90   # 内存使用率 > 90% 告警
    DEFAULT_DISK_THRESHOLD = 85      # 磁盘使用率 > 85% 告警
    
    # 告警持续时间 (秒) - 超过此时间持续告警才触发
    ALERT_DURATION_THRESHOLD = 180   # 3分钟
    
    # ============ 高并发配置 ============
    # Session 类型
    SESSION_TYPE = 'filesystem'
    PERMANENT_SESSION_LIFETIME = 3600  # 1小时
    
    # ============ 安全配置 ============
    # 密码策略
    PASSWORD_MIN_LENGTH = 8
    PASSWORD_REQUIRE_UPPERCASE = True
    PASSWORD_REQUIRE_LOWERCASE = True
    PASSWORD_REQUIRE_DIGIT = True
    PASSWORD_REQUIRE_SPECIAL = False
    
    # 命令过滤 - 高风险关键词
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
    
    # ============ 性能配置 ============
    # 缓存配置
    CACHE_TYPE = 'simple'  # 生产环境可使用 Redis
    CACHE_DEFAULT_TIMEOUT = 300


class DevelopmentConfig(Config):
    """开发环境配置"""
    DEBUG = True
    TESTING = False


class ProductionConfig(Config):
    """生产环境配置"""
    DEBUG = False
    TESTING = False
    # 生产环境建议使用 Redis 缓存
    # CACHE_TYPE = 'redis'
    # CACHE_REDIS_URL = 'redis://localhost:6379/0'


class TestingConfig(Config):
    """测试环境配置"""
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'


# 配置字典
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}
