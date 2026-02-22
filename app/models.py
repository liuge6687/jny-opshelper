from datetime import datetime, timezone

from flask_login import UserMixin

from .extensions import db


def utcnow():
    return datetime.now(timezone.utc)


class Role(db.Model):
    __tablename__ = 'roles'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(32), unique=True, nullable=False)
    description = db.Column(db.String(128), nullable=True)
    permissions = db.Column(db.JSON, default=dict)

    DEFAULT_PERMISSIONS = {
        'admin': {
            'k8s': ['read', 'write', 'delete'],
            'docker': ['read', 'write', 'delete'],
            'system': ['read', 'write'],
            'alert': ['read', 'config'],
            'audit': ['read'],
            'user': ['manage'],
            'terminal': ['exec'],
        },
        'operator': {
            'k8s': ['read', 'write'],
            'docker': ['read', 'write'],
            'system': ['read'],
            'alert': ['read'],
            'audit': [],
            'user': [],
            'terminal': ['exec'],
        },
        'viewer': {
            'k8s': ['read'],
            'docker': ['read'],
            'system': ['read'],
            'alert': ['read'],
            'audit': [],
            'user': [],
            'terminal': [],
        },
    }

    @staticmethod
    def get_default_permissions(role_name):
        return Role.DEFAULT_PERMISSIONS.get(role_name, {})

    def has_permission(self, permission):
        if not self.permissions:
            return False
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
            'permissions': self.permissions or {},
        }

    def __str__(self):
        return self.name


class User(UserMixin, db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    email = db.Column(db.String(128), unique=True, nullable=True)
    role_id = db.Column(db.Integer, db.ForeignKey('roles.id'), nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    is_superuser = db.Column(db.Boolean, default=False)

    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)
    last_login = db.Column(db.DateTime)

    role_rel = db.relationship('Role', backref='users', lazy=True)

    _pending_role_name = None

    @property
    def role_name(self):
        return self.role_rel.name if self.role_rel else 'viewer'

    @property
    def role(self):
        # Backward-compatible string role interface used across routes/tests.
        return self.role_name

    @role.setter
    def role(self, value):
        if isinstance(value, Role):
            self.role_rel = value
            self._pending_role_name = None
            return

        role_name = (value or '').strip().lower()
        if not role_name:
            return

        role_obj = Role.query.filter_by(name=role_name).first()
        if role_obj:
            self.role_rel = role_obj
            self._pending_role_name = None
        else:
            default_permissions = Role.get_default_permissions(role_name)
            if default_permissions:
                role_obj = Role(
                    name=role_name,
                    description=f'Auto-created {role_name} role',
                    permissions=default_permissions,
                )
                db.session.add(role_obj)
                db.session.flush()
                self.role_rel = role_obj
                self._pending_role_name = None
            else:
                self._pending_role_name = role_name

    def resolve_pending_role(self):
        if not self._pending_role_name:
            return
        role_obj = Role.query.filter_by(name=self._pending_role_name).first()
        if not role_obj:
            default_permissions = Role.get_default_permissions(self._pending_role_name)
            if default_permissions:
                role_obj = Role(
                    name=self._pending_role_name,
                    description=f'Auto-created {self._pending_role_name} role',
                    permissions=default_permissions,
                )
                db.session.add(role_obj)
                db.session.flush()
        if role_obj:
            self.role_rel = role_obj
        self._pending_role_name = None

    def has_permission(self, permission):
        if self.is_superuser:
            return True
        if self.role_rel and self.role_rel.has_permission(permission):
            return True
        return False

    def can_access_namespace(self, namespace):
        if self.is_superuser:
            return True
        if self.role_name in {'admin', 'operator'}:
            return True
        return namespace in {'default', None, ''}

    def to_dict(self, include_sensitive=False):
        data = {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role_name,
            'is_active': self.is_active,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'last_login': self.last_login.isoformat() if self.last_login else None,
        }
        if include_sensitive:
            data['is_superuser'] = self.is_superuser
        return data


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    username = db.Column(db.String(64), nullable=True)

    action = db.Column(db.String(128), nullable=False, index=True)
    action_category = db.Column(db.String(32), nullable=True)

    target = db.Column(db.String(256), nullable=True)
    target_type = db.Column(db.String(32), nullable=True)
    namespace = db.Column(db.String(64), nullable=True)

    command = db.Column(db.Text, nullable=True)
    request_body = db.Column(db.JSON, nullable=True)

    result = db.Column(db.String(32), nullable=False)
    result_detail = db.Column(db.Text, nullable=True)

    ip = db.Column(db.String(64), nullable=True)
    user_agent = db.Column(db.String(256), nullable=True)

    created_at = db.Column(db.DateTime, default=utcnow, index=True)

    user = db.relationship('User', backref='audit_logs', lazy=True)

    __table_args__ = (
        db.Index('idx_audit_category_created', 'action_category', 'created_at'),
        db.Index('idx_audit_user_created', 'user_id', 'created_at'),
        db.Index('idx_audit_target_created', 'target_type', 'created_at'),
    )

    @property
    def detail(self):
        return self.result_detail

    @detail.setter
    def detail(self, value):
        self.result_detail = value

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
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }


class NodeMetric(db.Model):
    __tablename__ = 'node_metrics'

    id = db.Column(db.Integer, primary_key=True)
    node_name = db.Column(db.String(128), nullable=False, index=True)

    cpu_usage_percent = db.Column(db.Float)
    cpu_capacity = db.Column(db.Float)
    memory_usage_percent = db.Column(db.Float)
    memory_capacity = db.Column(db.Float)
    memory_used = db.Column(db.Float)
    disk_usage_percent = db.Column(db.Float)
    disk_capacity = db.Column(db.Float)

    network_rx = db.Column(db.Float)
    network_tx = db.Column(db.Float)

    status = db.Column(db.String(32))

    timestamp = db.Column(db.DateTime, default=utcnow, index=True)

    __table_args__ = (db.Index('idx_node_timestamp', 'node_name', 'timestamp'),)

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
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
        }


class PodMetric(db.Model):
    __tablename__ = 'pod_metrics'

    id = db.Column(db.Integer, primary_key=True)
    pod_name = db.Column(db.String(256), nullable=False, index=True)
    namespace = db.Column(db.String(64), nullable=False, index=True)
    container_name = db.Column(db.String(128))

    cpu_usage = db.Column(db.Float)
    cpu_limit = db.Column(db.Float)
    memory_usage = db.Column(db.Float)
    memory_limit = db.Column(db.Float)
    memory_usage_percent = db.Column(db.Float)

    status = db.Column(db.String(32))
    restart_count = db.Column(db.Integer, default=0)

    timestamp = db.Column(db.DateTime, default=utcnow, index=True)

    __table_args__ = (db.Index('idx_pod_namespace_timestamp', 'namespace', 'timestamp'),)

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
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
        }


class AlertRule(db.Model):
    __tablename__ = 'alert_rules'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), unique=True, nullable=False)
    description = db.Column(db.String(256))

    metric_type = db.Column(db.String(32), nullable=False)
    target = db.Column(db.String(128))
    operator = db.Column(db.String(8), nullable=False)
    threshold = db.Column(db.Float, nullable=False)
    duration = db.Column(db.Integer, default=60)

    level = db.Column(db.String(16), nullable=False)
    level_value = db.Column(db.Integer, default=1)

    enabled = db.Column(db.Boolean, default=True)
    notify_channels = db.Column(db.JSON, default=list)

    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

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
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }


class Alert(db.Model):
    __tablename__ = 'alerts'

    id = db.Column(db.Integer, primary_key=True)
    rule_id = db.Column(db.Integer, db.ForeignKey('alert_rules.id'))

    title = db.Column(db.String(256), nullable=False)
    message = db.Column(db.Text)
    level = db.Column(db.String(16), nullable=False)

    target = db.Column(db.String(128))
    namespace = db.Column(db.String(64))
    metric_value = db.Column(db.Float)

    status = db.Column(db.String(16), default='firing')
    acknowledged_by = db.Column(db.Integer, db.ForeignKey('users.id'))
    acknowledged_at = db.Column(db.DateTime)
    resolved_at = db.Column(db.DateTime)

    fired_at = db.Column(db.DateTime, default=utcnow, index=True)
    created_at = db.Column(db.DateTime, default=utcnow)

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
            'resolved_at': self.resolved_at.isoformat() if self.resolved_at else None,
        }


class SystemConfig(db.Model):
    __tablename__ = 'system_configs'

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(64), unique=True, nullable=False, index=True)
    value = db.Column(db.Text)
    value_type = db.Column(db.String(16), default='string')
    description = db.Column(db.String(256))

    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'key': self.key,
            'value': self.value,
            'value_type': self.value_type,
            'description': self.description,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }
