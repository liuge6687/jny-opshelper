# -*- coding: utf-8 -*-
"""
Flask 智能运维平台 - 增强版数据模型
支持 MySQL、多角色权限、监控数据存储
"""

from datetime import datetime, timezone
from flask_login import UserMixin
from .extensions import db
import json


# ============ 用户与权限模型 ============

class Role(db.Model):
    """角色模型 - 支持多角色分级"""
    __tablename__ = 'roles'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(32), unique=True, nullable=False)  # admin, operator, viewer
    description = db.Column(db.String(128))
    permissions = db.Column(db.JSON, default=dict)  # 细粒度权限控制
    
    # 权限常量
    PERMISSION_K8S_READ = 'k8s:read'
    PERMISSION_K8S_WRITE = 'k8s:write'
    PERMISSION_K8S_DELETE = 'k8s:delete'
    PERMISSION_DOCKER_READ = 'docker:read'
    PERMISSION_DOCKER_WRITE = 'docker:write'
    PERMISSION_DOCKER_DELETE = 'docker:delete'
    PERMISSION_SYSTEM_READ = 'system:read'
    PERMISSION_SYSTEM_WRITE = 'system:write'
    PERMISSION_ALERT_CONFIG = 'alert:config'
    PERMISSION_AUDIT_VIEW = 'audit:view'
    PERMISSION_USER_MANAGE = 'user:manage'
    PERMISSION_TERMINAL = 'terminal:exec'
    
    # 角色默认权限
    DEFAULT_PERMISSIONS = {
        'admin': {
            'k8s': ['read', 'write', 'delete'],
            'docker': ['read', 'write', 'delete'],
            'system': ['read', 'write'],
            'alert': ['read', 'config'],
            'audit': ['read'],
            'user': ['manage'],
            'terminal': ['exec']
        },
        'operator': {
            'k8s': ['read', 'write'],
            'docker': ['read', 'write'],
            'system': ['read'],
            'alert': ['read'],
            'audit': ['read'],
            'terminal': ['exec']
        },
        'viewer': {
            'k8s': ['read'],
            'docker': ['read'],
            'system': ['read'],
            'alert': ['read'],
            'audit': ['read']
        }
    }
    
    @staticmethod
    def get_default_permissions(role_name):
        """获取角色的默认权限"""
        return Role.DEFAULT_PERMISSIONS.get(role_name, {})
    
    def has_permission(self, permission):
        """检查是否拥有指定权限"""
        if not self.permissions:
            return False
        
        # 解析权限格式: k8s:read -> module:action
        parts = permission.split(':')
        if len(parts) != 2:
            return False
        
        module, action = parts
        module_perms = self.permissions.get(module, [])
        return action in module_perms or '*' in module_perms
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'permissions': self.permissions
        }


class User(UserMixin, db.Model):
    """用户模型 - 增强版"""
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    email = db.Column(db.String(128), unique=True, nullable=True)
    role_id = db.Column(db.Integer, db.ForeignKey('roles.id'), default=3)  # 默认 viewer
    is_active = db.Column(db.Boolean, default=True)
    is_superuser = db.Column(db.Boolean, default=False)  # 超级管理员
    
    # 时间戳
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), 
                          onupdate=lambda: datetime.now(timezone.utc))
    last_login = db.Column(db.DateTime)
    
    # 关系
    role = db.relationship('Role', backref='users', lazy=True)
    
    @property
    def role_name(self):
        """获取角色名称"""
        return self.role.name if self.role else 'unknown'
    
    def has_permission(self, permission):
        """检查用户是否拥有指定权限"""
        if self.is_superuser:
            return True
        if self.role and self.role.has_permission(permission):
            return True
        return False
    
    def can_access_namespace(self, namespace):
        """检查用户是否可以访问指定命名空间"""
        if self.is_superuser:
            return True
        # 管理员和运维者可以访问所有命名空间
        if self.role_name in ['admin', 'operator']:
            return True
        return False
    
    def to_dict(self, include_sensitive=False):
        data = {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role.to_dict() if self.role else None,
            'is_active': self.is_active,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'last_login': self.last_login.isoformat() if self.last_login else None
        }
        return data


# ============ 审计日志模型 ============

class AuditLog(db.Model):
    """审计日志模型 - 增强版"""
    __tablename__ = 'audit_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    username = db.Column(db.String(64))  # 冗余存储，便于查询
    
    # 操作类型
    action = db.Column(db.String(128), nullable=False, index=True)
    action_category = db.Column(db.String(32))  # k8s, docker, system, auth, alert
    
    # 操作目标
    target = db.Column(db.String(256), nullable=True)
    target_type = db.Column(db.String(32))  # pod, service, deployment, container, user
    namespace = db.Column(db.String(64))  # Kubernetes 命名空间
    
    # 操作详情
    command = db.Column(db.Text)  # 执行的命令
    request_body = db.Column(db.JSON)  # 请求体
    
    # 结果
    result = db.Column(db.String(32), nullable=False)  # success, failed, blocked
    result_detail = db.Column(db.Text)  # 错误详情
    
    # 来源
    ip = db.Column(db.String(64), nullable=True)
    user_agent = db.Column(db.String(256))
    
    # 时间
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    
    # 关系
    user = db.relationship('User', backref='audit_logs', lazy=True)
    
    # 索引
    __table_args__ = (
        db.Index('idx_audit_category_created', 'action_category', 'created_at'),
        db.Index('idx_audit_user_created', 'user_id', 'created_at'),
        db.Index('idx_audit_target_created', 'target_type', 'created_at'),
    )
    
    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'username': self.username,
            'action': self.action,
            'action_category': self.action_category,
            'target': self.target,
            'target_type': self.target_type,
            'namespace': self.namespace,
            'command': self.command,
            'result': self.result,
            'result_detail': self.result_detail,
            'ip': self.ip,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }


# ============ 监控数据模型 ============

class NodeMetric(db.Model):
    """节点监控数据"""
    __tablename__ = 'node_metrics'
    
    id = db.Column(db.Integer, primary_key=True)
    node_name = db.Column(db.String(128), nullable=False, index=True)
    
    # 资源指标
    cpu_usage_percent = db.Column(db.Float)  # CPU 使用率
    cpu_capacity = db.Column(db.Float)      # CPU 容量 (核数)
    memory_usage_percent = db.Column(db.Float)  # 内存使用率
    memory_capacity = db.Column(db.Float)    # 内存容量 (MB)
    memory_used = db.Column(db.Float)       # 已用内存 (MB)
    disk_usage_percent = db.Column(db.Float) # 磁盘使用率
    disk_capacity = db.Column(db.Float)      # 磁盘容量 (GB)
    
    # 网络
    network_rx = db.Column(db.Float)        # 网络接收 (MB/s)
    network_tx = db.Column(db.Float)        # 网络发送 (MB/s)
    
    # 状态
    status = db.Column(db.String(32))       # Ready, NotReady
    
    # 时间
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    
    # 索引
    __table_args__ = (
        db.Index('idx_node_timestamp', 'node_name', 'timestamp'),
    )
    
    def to_dict(self):
        return {
            'id': self.id,
            'node_name': self.node_name,
            'cpu_usage_percent': self.cpu_usage_percent,
            'cpu_capacity': self.cpu_capacity,
            'memory_usage_percent': self.memory_usage_percent,
            'memory_capacity': self.memory_capacity,
            'memory_used': self.memory_used,
            'disk_usage_percent': self.disk_usage_percent,
            'status': self.status,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None
        }


class PodMetric(db.Model):
    """Pod 监控数据"""
    __tablename__ = 'pod_metrics'
    
    id = db.Column(db.Integer, primary_key=True)
    pod_name = db.Column(db.String(256), nullable=False, index=True)
    namespace = db.Column(db.String(64), nullable=False, index=True)
    container_name = db.Column(db.String(128))
    
    # 资源指标
    cpu_usage = db.Column(db.Float)         # CPU 使用 (m cores)
    cpu_limit = db.Column(db.Float)         # CPU 限制
    memory_usage = db.Column(db.Float)      # 内存使用 (Mi)
    memory_limit = db.Column(db.Float)      # 内存限制
    memory_usage_percent = db.Column(db.Float)  # 内存使用率
    
    # 状态
    status = db.Column(db.String(32))
    restart_count = db.Column(db.Integer, default=0)
    
    # 时间
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    
    # 索引
    __table_args__ = (
        db.Index('idx_pod_namespace_timestamp', 'namespace', 'timestamp'),
    )
    
    def to_dict(self):
        return {
            'id': self.id,
            'pod_name': self.pod_name,
            'namespace': self.namespace,
            'container_name': self.container_name,
            'cpu_usage': self.cpu_usage,
            'cpu_limit': self.cpu_limit,
            'memory_usage': self.memory_usage,
            'memory_limit': self.memory_limit,
            'memory_usage_percent': self.memory_usage_percent,
            'status': self.status,
            'restart_count': self.restart_count,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None
        }


# ============ 告警模型 ============

class AlertRule(db.Model):
    """告警规则"""
    __tablename__ = 'alert_rules'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), unique=True, nullable=False)
    description = db.Column(db.String(256))
    
    # 告警条件
    metric_type = db.Column(db.String(32), nullable=False)  # cpu, memory, disk, pod_status
    target = db.Column(db.String(128))  # 目标节点/Pod/命名空间
    operator = db.Column(db.String(8), nullable=False)  # >, <, >=, <=, ==
    threshold = db.Column(db.Float, nullable=False)
    duration = db.Column(db.Integer, default=60)  # 持续时间(秒)
    
    # 告警级别
    level = db.Column(db.String(16), nullable=False)  # info, warning, critical
    level_value = db.Column(db.Integer, default=1)  # 1=info, 2=warning, 3=critical
    
    # 通知设置
    enabled = db.Column(db.Boolean, default=True)
    notify_channels = db.Column(db.JSON, default=list)  # email, webhook, sms
    
    # 时间
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc),
                          onupdate=lambda: datetime.now(timezone.utc))
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'metric_type': self.metric_type,
            'target': self.target,
            'operator': self.operator,
            'threshold': self.threshold,
            'duration': self.duration,
            'level': self.level,
            'level_value': self.level_value,
            'enabled': self.enabled,
            'notify_channels': self.notify_channels,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }


class Alert(db.Model):
    """告警记录"""
    __tablename__ = 'alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    rule_id = db.Column(db.Integer, db.ForeignKey('alert_rules.id'))
    
    # 告警信息
    title = db.Column(db.String(256), nullable=False)
    message = db.Column(db.Text)
    level = db.Column(db.String(16), nullable=False)
    
    # 告警对象
    target = db.Column(db.String(128))  # 节点名/Pod名
    namespace = db.Column(db.String(64))
    metric_value = db.Column(db.Float)  # 触发告警的指标值
    
    # 状态
    status = db.Column(db.String(16), default='firing')  # firing, resolved, acknowledged
    acknowledged_by = db.Column(db.Integer, db.ForeignKey('users.id'))
    acknowledged_at = db.Column(db.DateTime)
    resolved_at = db.Column(db.DateTime)
    
    # 时间
    fired_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    
    # 关系
    rule = db.relationship('AlertRule', backref='alerts')
    ack_by_user = db.relationship('User', backref='acknowledged_alerts')
    
    def to_dict(self):
        return {
            'id': self.id,
            'rule_id': self.rule_id,
            'title': self.title,
            'message': self.message,
            'level': self.level,
            'target': self.target,
            'namespace': self.namespace,
            'metric_value': self.metric_value,
            'status': self.status,
            'fired_at': self.fired_at.isoformat() if self.fired_at else None,
            'resolved_at': self.resolved_at.isoformat() if self.resolved_at else None
        }


# ============ 系统配置模型 ============

class SystemConfig(db.Model):
    """系统配置"""
    __tablename__ = 'system_configs'
    
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(64), unique=True, nullable=False, index=True)
    value = db.Column(db.Text)
    value_type = db.Column(db.String(16), default='string')  # string, int, float, bool, json
    description = db.Column(db.String(256))
    
    # 时间
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc),
                          onupdate=lambda: datetime.now(timezone.utc))
    
    def to_dict(self):
        return {
            'id': self.id,
            'key': self.key,
            'value': self.value,
            'value_type': self.value_type,
            'description': self.description,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None
        }
