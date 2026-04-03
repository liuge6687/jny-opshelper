from datetime import datetime, timezone

from flask_login import UserMixin

from .extensions import db


def utcnow():
    return datetime.now(timezone.utc)


def serialize_utc_datetime(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


LEGACY_TO_RBAC_ROLE_CODE = {
    'admin': 'super_admin',
    'operator': 'ops_engineer',
    'viewer': 'read_only',
}

RBAC_TO_LEGACY_ROLE_NAME = {
    'super_admin': 'admin',
    'ops_engineer': 'operator',
    'read_only': 'viewer',
}

RBAC_DEFAULT_NAMESPACE_ALLOWLIST = {
    'super_admin': ['*'],
    'ops_engineer': ['*'],
    'read_only': ['default'],
}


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
            'host': ['read', 'write', 'delete'],
            'system': ['read', 'write'],
            'alert': ['read', 'config'],
            'audit': ['read'],
            'user': ['manage'],
            'terminal': ['exec'],
        },
        'operator': {
            'k8s': ['read', 'write'],
            'docker': ['read', 'write'],
            'host': ['read', 'write'],
            'system': ['read'],
            'alert': ['read'],
            'audit': [],
            'user': [],
            'terminal': ['exec'],
        },
        'viewer': {
            'k8s': ['read'],
            'docker': ['read'],
            'host': ['read'],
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


class RbacRole(db.Model):
    __tablename__ = 'role'

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(64), unique=True, nullable=False, index=True)
    name = db.Column(db.String(64), nullable=False)
    description = db.Column(db.String(255), nullable=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    role_permissions = db.relationship('RolePermission', back_populates='role', lazy='selectin')
    user_roles = db.relationship('UserRole', back_populates='role', lazy='selectin')
    file_acls = db.relationship('FileAcl', back_populates='role', lazy='selectin', cascade='all, delete-orphan')


class Permission(db.Model):
    __tablename__ = 'permission'

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(128), unique=True, nullable=False, index=True)
    module = db.Column(db.String(64), nullable=False, index=True)
    action = db.Column(db.String(64), nullable=False, index=True)
    description = db.Column(db.String(255), nullable=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    role_permissions = db.relationship('RolePermission', back_populates='permission', lazy='selectin')


class RolePermission(db.Model):
    __tablename__ = 'role_permission'

    role_id = db.Column(db.Integer, db.ForeignKey('role.id'), primary_key=True)
    permission_id = db.Column(db.Integer, db.ForeignKey('permission.id'), primary_key=True)
    created_at = db.Column(db.DateTime, default=utcnow)

    role = db.relationship('RbacRole', back_populates='role_permissions')
    permission = db.relationship('Permission', back_populates='role_permissions')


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
    user_roles = db.relationship(
        'UserRole',
        back_populates='user',
        lazy='selectin',
        cascade='all, delete-orphan',
    )

    _pending_role_name = None

    @property
    def role_name(self):
        if self.role_rel:
            return self.role_rel.name
        for binding in self.get_active_user_roles():
            role_code = getattr(binding.role, 'code', '')
            mapped = RBAC_TO_LEGACY_ROLE_NAME.get(role_code)
            if mapped:
                return mapped
        return 'viewer'

    @property
    def role(self):
        # Backward-compatible string role interface used across routes/tests.
        return self.role_name

    @role.setter
    def role(self, value):
        if isinstance(value, Role):
            self.role_rel = value
            self._pending_role_name = None
            self._ensure_default_rbac_binding(getattr(value, 'name', ''))
            return

        role_name = (value or '').strip().lower()
        if not role_name:
            return

        role_obj = Role.query.filter_by(name=role_name).first()
        if role_obj:
            self.role_rel = role_obj
            self._pending_role_name = None
            self._ensure_default_rbac_binding(role_name)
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
                self._ensure_default_rbac_binding(role_name)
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
            self._ensure_default_rbac_binding(self._pending_role_name)
        self._pending_role_name = None

    def has_permission(self, permission):
        if self.is_superuser:
            return True
        if self.has_rbac_permission(permission):
            return True
        if self.role_rel and self.role_rel.has_permission(permission):
            return True
        return False

    def _ensure_default_rbac_binding(self, legacy_role_name):
        role_code = LEGACY_TO_RBAC_ROLE_CODE.get((legacy_role_name or '').strip().lower())
        if not role_code:
            return

        with db.session.no_autoflush:
            role_obj = RbacRole.query.filter_by(code=role_code).first()
        if role_obj is None:
            role_obj = RbacRole(code=role_code, name=role_code, description='Auto-created RBAC role')
            db.session.add(role_obj)

        for binding in self.user_roles:
            binding_role_code = getattr(binding.role, 'code', None)
            if binding.role_id == role_obj.id or binding_role_code == role_code:
                return

        allowlist = RBAC_DEFAULT_NAMESPACE_ALLOWLIST.get(role_code, ['default'])
        self.user_roles.append(UserRole(role=role_obj, namespace_allowlist=list(allowlist)))

    def get_active_user_roles(self):
        return [
            binding
            for binding in (self.user_roles or [])
            if binding.is_active and binding.role and binding.role.is_active
        ]

    def has_rbac_permission(self, permission_code, namespace=None):
        if self.is_superuser:
            return True

        permission_code = (permission_code or '').strip()
        if not permission_code:
            return False

        target_ns = (namespace or '').strip()
        for binding in self.get_active_user_roles():
            role = binding.role
            role_perm_codes = {
                rp.permission.code
                for rp in (role.role_permissions or [])
                if rp.permission and rp.permission.is_active
            }
            if permission_code not in role_perm_codes and '*' not in role_perm_codes:
                continue

            if not target_ns:
                return True

            allowlist = set(binding.namespace_allowlist or [])
            if '*' in allowlist or target_ns in allowlist:
                return True

        return False

    def can_access_namespace(self, namespace):
        if self.is_superuser:
            return True
        target_ns = (namespace or '').strip()
        if not target_ns:
            return True
        bindings = self.get_active_user_roles()
        if bindings:
            for binding in bindings:
                allowlist = set(binding.namespace_allowlist or [])
                if '*' in allowlist or target_ns in allowlist:
                    return True
            return False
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


class UserRole(db.Model):
    __tablename__ = 'user_role'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    role_id = db.Column(db.Integer, db.ForeignKey('role.id'), nullable=False, index=True)
    namespace_allowlist = db.Column(db.JSON, default=list)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    user = db.relationship('User', back_populates='user_roles')
    role = db.relationship('RbacRole', back_populates='user_roles')

    __table_args__ = (db.UniqueConstraint('user_id', 'role_id', name='uq_user_role_user_role'),)


class FileAcl(db.Model):
    __tablename__ = 'file_acl'

    id = db.Column(db.Integer, primary_key=True)
    role_id = db.Column(db.Integer, db.ForeignKey('role.id'), nullable=False, index=True)
    base_path = db.Column(db.String(1024), nullable=False)
    can_read = db.Column(db.Boolean, default=False, nullable=False)
    can_write = db.Column(db.Boolean, default=False, nullable=False)
    can_delete = db.Column(db.Boolean, default=False, nullable=False)

    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    role = db.relationship('RbacRole', back_populates='file_acls')

    __table_args__ = (db.UniqueConstraint('role_id', 'base_path', name='uq_file_acl_role_base_path'),)


class JobTemplate(db.Model):
    __tablename__ = 'job_templates'

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(64), unique=True, nullable=False, index=True)
    name = db.Column(db.String(128), nullable=False)
    description = db.Column(db.String(255))
    required_permission = db.Column(db.String(128), nullable=False)
    handler = db.Column(db.String(64), nullable=False)
    default_params = db.Column(db.JSON, default=dict)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)


class JobRun(db.Model):
    __tablename__ = 'job_runs'

    id = db.Column(db.Integer, primary_key=True)
    template_id = db.Column(db.Integer, db.ForeignKey('job_templates.id'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    username = db.Column(db.String(64), nullable=True)

    status = db.Column(db.String(16), default='pending', nullable=False, index=True)
    params = db.Column(db.JSON, default=dict)
    result_payload = db.Column(db.JSON, default=dict)
    result_message = db.Column(db.String(255))
    duration_ms = db.Column(db.Integer, nullable=True)

    started_at = db.Column(db.DateTime, nullable=True)
    finished_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    template = db.relationship('JobTemplate', backref='runs', lazy=True)
    user = db.relationship('User', backref='job_runs', lazy=True)

    def to_dict(self):
        return {
            'id': self.id,
            'template_id': self.template_id,
            'template_code': self.template.code if self.template else None,
            'template_name': self.template.name if self.template else None,
            'user_id': self.user_id,
            'username': self.username,
            'status': self.status,
            'params': self.params or {},
            'result_payload': self.result_payload or {},
            'result_message': self.result_message,
            'duration_ms': self.duration_ms,
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'finished_at': self.finished_at.isoformat() if self.finished_at else None,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }


class JobSchedule(db.Model):
    __tablename__ = 'job_schedules'

    id = db.Column(db.Integer, primary_key=True)
    template_id = db.Column(db.Integer, db.ForeignKey('job_templates.id'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    username = db.Column(db.String(64), nullable=True)

    cron_expr = db.Column(db.String(64), nullable=False)
    next_run_at = db.Column(db.DateTime, nullable=True)
    params = db.Column(db.JSON, default=dict)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    created_at = db.Column(db.DateTime, default=utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    template = db.relationship('JobTemplate', backref='schedules', lazy=True)
    user = db.relationship('User', backref='job_schedules', lazy=True)

    def to_dict(self):
        return {
            'id': self.id,
            'template_id': self.template_id,
            'template_code': self.template.code if self.template else None,
            'template_name': self.template.name if self.template else None,
            'user_id': self.user_id,
            'username': self.username,
            'cron_expr': self.cron_expr,
            'next_run_at': self.next_run_at.isoformat() if self.next_run_at else None,
            'params': self.params or {},
            'is_active': self.is_active,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }


class Host(db.Model):
    __tablename__ = 'hosts'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), nullable=False, unique=True, index=True)
    hostname = db.Column(db.String(255), nullable=False, index=True)
    port = db.Column(db.Integer, default=22, nullable=False)
    username = db.Column(db.String(64), nullable=True)
    auth_type = db.Column(db.String(32), default='password', nullable=False)
    ssh_password_encrypted = db.Column(db.Text, nullable=True)
    ssh_private_key_encrypted = db.Column(db.Text, nullable=True)
    ssh_passphrase_encrypted = db.Column(db.Text, nullable=True)
    environment = db.Column(db.String(32), default='prod', nullable=False, index=True)
    tags = db.Column(db.String(255), nullable=True)
    description = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(16), default='online', nullable=False, index=True)
    last_check_at = db.Column(db.DateTime, nullable=True, index=True)
    last_latency_ms = db.Column(db.Integer, nullable=True)
    last_error = db.Column(db.Text, nullable=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    @property
    def ssh_password(self):
        from .utils.secret_store import decrypt_text

        return decrypt_text(self.ssh_password_encrypted)

    @ssh_password.setter
    def ssh_password(self, value):
        from .utils.secret_store import encrypt_text

        self.ssh_password_encrypted = encrypt_text(value)

    @property
    def ssh_private_key(self):
        from .utils.secret_store import decrypt_text

        return decrypt_text(self.ssh_private_key_encrypted)

    @ssh_private_key.setter
    def ssh_private_key(self, value):
        from .utils.secret_store import encrypt_text

        self.ssh_private_key_encrypted = encrypt_text(value)

    @property
    def ssh_passphrase(self):
        from .utils.secret_store import decrypt_text

        return decrypt_text(self.ssh_passphrase_encrypted)

    @ssh_passphrase.setter
    def ssh_passphrase(self, value):
        from .utils.secret_store import encrypt_text

        self.ssh_passphrase_encrypted = encrypt_text(value)

    @property
    def has_password(self):
        return bool(self.ssh_password_encrypted)

    @property
    def has_private_key(self):
        return bool(self.ssh_private_key_encrypted)

    @property
    def has_passphrase(self):
        return bool(self.ssh_passphrase_encrypted)

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'hostname': self.hostname,
            'port': self.port,
            'username': self.username,
            'auth_type': self.auth_type,
            'environment': self.environment,
            'tags': self.tags,
            'description': self.description,
            'status': self.status,
            'last_check_at': serialize_utc_datetime(self.last_check_at),
            'last_latency_ms': self.last_latency_ms,
            'last_error': self.last_error,
            'is_active': self.is_active,
            'has_password': self.has_password,
            'has_private_key': self.has_private_key,
            'created_at': serialize_utc_datetime(self.created_at),
            'updated_at': serialize_utc_datetime(self.updated_at),
        }


class NotificationChannel(db.Model):
    __tablename__ = 'notification_channels'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), nullable=False, unique=True, index=True)
    channel_type = db.Column(db.String(32), nullable=False, index=True)
    webhook_url_encrypted = db.Column(db.Text, nullable=True)
    events = db.Column(db.JSON, default=list)
    keyword = db.Column(db.String(64), nullable=True)
    mention_mobile_list = db.Column(db.JSON, default=list)
    description = db.Column(db.String(255), nullable=True)
    enabled = db.Column(db.Boolean, default=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utcnow, index=True)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    @property
    def webhook_url(self):
        from .utils.secret_store import decrypt_text

        return decrypt_text(self.webhook_url_encrypted)

    @webhook_url.setter
    def webhook_url(self, value):
        from .utils.secret_store import encrypt_text

        self.webhook_url_encrypted = encrypt_text(value)

    def webhook_url_masked(self):
        from .utils.secret_store import mask_secret

        try:
            raw = self.webhook_url
        except ValueError:
            return '[encrypted-unavailable]'
        return mask_secret(raw)

    def supports_event(self, event_type):
        if not self.enabled:
            return False
        configured = list(self.events or [])
        if not configured:
            return True
        return event_type in configured

    def to_dict(self, include_secret=False):
        data = {
            'id': self.id,
            'name': self.name,
            'channel_type': self.channel_type,
            'events': list(self.events or []),
            'keyword': self.keyword,
            'mention_mobile_list': list(self.mention_mobile_list or []),
            'description': self.description,
            'enabled': self.enabled,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
            'webhook_url_masked': self.webhook_url_masked() if self.webhook_url_encrypted else '',
        }
        if include_secret:
            try:
                data['webhook_url'] = self.webhook_url
            except ValueError:
                data['webhook_url'] = ''
                data['webhook_url_error'] = 'encrypted-unavailable'
        return data


class NotificationLog(db.Model):
    __tablename__ = 'notification_logs'

    id = db.Column(db.Integer, primary_key=True)
    channel_id = db.Column(db.Integer, db.ForeignKey('notification_channels.id', ondelete='CASCADE'), nullable=False, index=True)
    alert_id = db.Column(db.Integer, db.ForeignKey('alerts.id', ondelete='SET NULL'), nullable=True, index=True)
    event_type = db.Column(db.String(32), nullable=False, index=True)
    status = db.Column(db.String(16), nullable=False, index=True)
    request_payload = db.Column(db.JSON, default=dict)
    response_code = db.Column(db.Integer, nullable=True)
    response_body = db.Column(db.Text, nullable=True)
    error_message = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow, index=True)

    channel = db.relationship(
        'NotificationChannel',
        backref=db.backref('logs', lazy=True, cascade='all, delete-orphan', passive_deletes=True),
    )
    alert = db.relationship('Alert', backref=db.backref('notification_logs', lazy=True, passive_deletes=True))

    def to_dict(self):
        return {
            'id': self.id,
            'channel_id': self.channel_id,
            'channel_name': self.channel.name if self.channel else None,
            'alert_id': self.alert_id,
            'event_type': self.event_type,
            'status': self.status,
            'response_code': self.response_code,
            'response_body': self.response_body,
            'error_message': self.error_message,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }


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
