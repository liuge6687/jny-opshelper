import os
from time import perf_counter

from flask import Flask, g, render_template, request

from .config import config
from .extensions import db, login_manager, migrate
from .models import (
    AlertRule,
    FileAcl,
    JobTemplate,
    Permission,
    RbacRole,
    Role,
    RolePermission,
    User,
    UserRole,
)


DEFAULT_ROLES = {
    'admin': 'Cluster administrator',
    'operator': 'Operation engineer',
    'viewer': 'Read-only operator',
}

RBAC_DEFAULT_ROLES = {
    'super_admin': {'name': 'Super Administrator', 'description': 'Platform super administrator'},
    'ops_engineer': {'name': 'Ops Engineer', 'description': 'Platform operation engineer'},
    'read_only': {'name': 'Read Only', 'description': 'Read-only user'},
}

RBAC_DEFAULT_PERMISSIONS = {
    'resource.read': {'module': 'resource', 'action': 'read', 'description': 'Read resources'},
    'resource.delete': {'module': 'resource', 'action': 'delete', 'description': 'Delete resources'},
    'resource.yaml.modify': {'module': 'resource', 'action': 'yaml_modify', 'description': 'Modify YAML'},
    'container.terminal.exec': {'module': 'container', 'action': 'terminal_exec', 'description': 'Access container terminal'},
    'resource.batch.operate': {'module': 'resource', 'action': 'batch_operate', 'description': 'Batch operations'},
    'file.read': {'module': 'file', 'action': 'read', 'description': 'Read files and directories'},
    'file.write': {'module': 'file', 'action': 'write', 'description': 'Write files and upload content'},
    'file.delete': {'module': 'file', 'action': 'delete', 'description': 'Delete files and directories'},
    'job.run': {'module': 'job', 'action': 'run', 'description': 'Run operation jobs'},
    'job.schedule': {'module': 'job', 'action': 'schedule', 'description': 'Create job schedules'},
    'job.read': {'module': 'job', 'action': 'read', 'description': 'Read job runs and schedules'},
}

RBAC_ROLE_PERMISSION_MAP = {
    'super_admin': list(RBAC_DEFAULT_PERMISSIONS.keys()),
    'ops_engineer': [
        'resource.read',
        'resource.delete',
        'resource.yaml.modify',
        'container.terminal.exec',
        'resource.batch.operate',
        'file.read',
        'file.write',
        'job.run',
        'job.schedule',
        'job.read',
    ],
    'read_only': ['resource.read', 'file.read', 'job.read'],
}

LEGACY_TO_RBAC_ROLE_CODE = {
    'admin': 'super_admin',
    'operator': 'ops_engineer',
    'viewer': 'read_only',
}

RBAC_DEFAULT_NAMESPACE_ALLOWLIST = {
    'super_admin': ['*'],
    'ops_engineer': ['*'],
    'read_only': ['default'],
}

RBAC_FILE_ACL_SEED = {
    'super_admin': [{'base_path': '/', 'can_read': True, 'can_write': True, 'can_delete': True}],
    'ops_engineer': [{'base_path': '/share', 'can_read': True, 'can_write': True, 'can_delete': False}],
    'read_only': [{'base_path': '/share', 'can_read': True, 'can_write': False, 'can_delete': False}],
}

JOB_TEMPLATE_SEED = [
    {
        'code': 'pod_health_scan',
        'name': 'Pod Health Scan',
        'description': 'Scan pods and summarize health status',
        'required_permission': 'resource.read',
        'handler': 'pod_health_scan',
        'default_params': {'namespace': 'default'},
    },
    {
        'code': 'log_collection',
        'name': 'Log Collection',
        'description': 'Collect key logs for troubleshooting',
        'required_permission': 'resource.read',
        'handler': 'log_collection',
        'default_params': {'namespace': 'default', 'tail': 200},
    },
    {
        'code': 'configmap_change_preview',
        'name': 'ConfigMap Change Preview',
        'description': 'Preview ConfigMap changes before apply',
        'required_permission': 'resource.yaml.modify',
        'handler': 'configmap_change_preview',
        'default_params': {'namespace': 'default'},
    },
]


def _ensure_roles_and_permissions():
    changed = False
    for name, description in DEFAULT_ROLES.items():
        role = Role.query.filter_by(name=name).first()
        if role is None:
            role = Role(name=name, description=description, permissions=Role.get_default_permissions(name))
            db.session.add(role)
            changed = True
        elif not role.permissions:
            role.permissions = Role.get_default_permissions(name)
            changed = True

    if changed:
        db.session.commit()

    viewer = Role.query.filter_by(name='viewer').first()
    if viewer is None:
        return

    users_without_role = User.query.filter(User.role_id.is_(None)).all()
    if users_without_role:
        for user in users_without_role:
            user.role_rel = viewer
        db.session.commit()


def _ensure_rbac_core_data():
    changed = False

    role_by_code = {}
    for code, spec in RBAC_DEFAULT_ROLES.items():
        role = RbacRole.query.filter_by(code=code).first()
        if role is None:
            role = RbacRole(
                code=code,
                name=spec['name'],
                description=spec['description'],
                is_active=True,
            )
            db.session.add(role)
            db.session.flush()
            changed = True
        role_by_code[code] = role

    perm_by_code = {}
    for code, spec in RBAC_DEFAULT_PERMISSIONS.items():
        perm = Permission.query.filter_by(code=code).first()
        if perm is None:
            perm = Permission(
                code=code,
                module=spec['module'],
                action=spec['action'],
                description=spec['description'],
                is_active=True,
            )
            db.session.add(perm)
            db.session.flush()
            changed = True
        perm_by_code[code] = perm

    for role_code, perm_codes in RBAC_ROLE_PERMISSION_MAP.items():
        role = role_by_code.get(role_code)
        if role is None:
            continue
        for perm_code in perm_codes:
            perm = perm_by_code.get(perm_code)
            if perm is None:
                continue
            existing = RolePermission.query.filter_by(role_id=role.id, permission_id=perm.id).first()
            if existing is None:
                db.session.add(RolePermission(role_id=role.id, permission_id=perm.id))
                changed = True

    for role_code, acl_specs in RBAC_FILE_ACL_SEED.items():
        role = role_by_code.get(role_code)
        if role is None:
            continue
        for acl in acl_specs:
            base_path = (acl.get('base_path') or '').strip()
            if not base_path:
                continue
            existing = FileAcl.query.filter_by(role_id=role.id, base_path=base_path).first()
            if existing is None:
                db.session.add(
                    FileAcl(
                        role_id=role.id,
                        base_path=base_path,
                        can_read=bool(acl.get('can_read')),
                        can_write=bool(acl.get('can_write')),
                        can_delete=bool(acl.get('can_delete')),
                    )
                )
                changed = True
            else:
                updated = False
                if existing.can_read != bool(acl.get('can_read')):
                    existing.can_read = bool(acl.get('can_read'))
                    updated = True
                if existing.can_write != bool(acl.get('can_write')):
                    existing.can_write = bool(acl.get('can_write'))
                    updated = True
                if existing.can_delete != bool(acl.get('can_delete')):
                    existing.can_delete = bool(acl.get('can_delete'))
                    updated = True
                if updated:
                    changed = True

    users = User.query.all()
    for user in users:
        legacy_role = (user.role_name or 'viewer').strip().lower()
        role_code = LEGACY_TO_RBAC_ROLE_CODE.get(legacy_role)
        if not role_code:
            continue
        role = role_by_code.get(role_code)
        if role is None:
            continue

        exists = UserRole.query.filter_by(user_id=user.id, role_id=role.id).first() if user.id else None
        if exists is None:
            db.session.add(
                UserRole(
                    user_id=user.id,
                    role_id=role.id,
                    namespace_allowlist=list(RBAC_DEFAULT_NAMESPACE_ALLOWLIST.get(role_code, ['default'])),
                    is_active=True,
                )
            )
            changed = True

    if changed:
        db.session.commit()


def _ensure_default_alert_rules(app):
    defaults = [
        {
            'name': 'node-cpu-warning',
            'description': 'Node CPU usage high',
            'metric_type': 'cpu',
            'operator': '>=',
            'threshold': float(app.config.get('DEFAULT_CPU_THRESHOLD', 80)),
            'duration': int(app.config.get('ALERT_DURATION_THRESHOLD', 180)),
            'level': 'warning',
            'level_value': 2,
        },
        {
            'name': 'node-memory-warning',
            'description': 'Node memory usage high',
            'metric_type': 'memory',
            'operator': '>=',
            'threshold': float(app.config.get('DEFAULT_MEMORY_THRESHOLD', 90)),
            'duration': int(app.config.get('ALERT_DURATION_THRESHOLD', 180)),
            'level': 'warning',
            'level_value': 2,
        },
        {
            'name': 'node-disk-warning',
            'description': 'Node disk usage high',
            'metric_type': 'disk',
            'operator': '>=',
            'threshold': float(app.config.get('DEFAULT_DISK_THRESHOLD', 85)),
            'duration': int(app.config.get('ALERT_DURATION_THRESHOLD', 180)),
            'level': 'warning',
            'level_value': 2,
        },
    ]

    changed = False
    for spec in defaults:
        existing = AlertRule.query.filter_by(name=spec['name']).first()
        if existing is None:
            db.session.add(AlertRule(**spec))
            changed = True

    if changed:
        db.session.commit()


def _ensure_default_job_templates():
    changed = False
    for spec in JOB_TEMPLATE_SEED:
        item = JobTemplate.query.filter_by(code=spec['code']).first()
        if item is None:
            db.session.add(JobTemplate(**spec, is_active=True))
            changed = True
            continue

        updated = False
        for field in ['name', 'description', 'required_permission', 'handler', 'default_params']:
            current_val = getattr(item, field)
            new_val = spec[field]
            if current_val != new_val:
                setattr(item, field, new_val)
                updated = True

        if not item.is_active:
            item.is_active = True
            updated = True

        if updated:
            changed = True

    if changed:
        db.session.commit()


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)

    env_name = os.environ.get('FLASK_ENV', 'default')
    app.config.from_object(config.get(env_name, config['default']))
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.instance_path, exist_ok=True)

    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)

    from .blueprints.auth.routes import bp as auth_bp
    from .blueprints.dashboard.routes import bp as dashboard_bp
    from .blueprints.system.routes import bp as system_bp
    from .blueprints.files.routes import bp as files_bp
    from .blueprints.jobs.routes import bp as jobs_bp
    from .blueprints.health.routes import bp as health_bp
    from .blueprints.metrics.routes import bp as metrics_bp
    from .blueprints.docker.routes import bp as docker_bp
    from .blueprints.monitor.routes import bp as monitor_bp
    from .blueprints.k8s.routes import bp as k8s_bp
    from .blueprints.terminal.routes import bp as terminal_bp
    from .blueprints.audit.routes import bp as audit_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(system_bp)
    app.register_blueprint(files_bp)
    app.register_blueprint(jobs_bp)
    app.register_blueprint(health_bp)
    app.register_blueprint(metrics_bp)
    app.register_blueprint(docker_bp)
    app.register_blueprint(monitor_bp)
    app.register_blueprint(k8s_bp)
    app.register_blueprint(terminal_bp)
    app.register_blueprint(audit_bp)

    with app.app_context():
        db.create_all()
        _ensure_roles_and_permissions()
        _ensure_rbac_core_data()
        _ensure_default_alert_rules(app)
        _ensure_default_job_templates()


    @app.before_request
    def _track_request_start():
        g._request_started_at = perf_counter()

    @app.after_request
    def _track_request_end(response):
        started = getattr(g, '_request_started_at', None)
        if started is None:
            return response
        if request.path.startswith('/static/'):
            return response

        try:
            from .utils.request_metrics import record_request_metric

            duration_ms = (perf_counter() - started) * 1000
            record_request_metric(
                path=request.path,
                method=request.method,
                status_code=response.status_code,
                duration_ms=duration_ms,
            )
        except Exception:
            return response
        return response

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    @app.errorhandler(403)
    def forbidden(_):
        return render_template('errors/403.html'), 403

    @app.errorhandler(404)
    def not_found(_):
        return render_template('errors/404.html'), 404

    @app.errorhandler(500)
    def server_error(_):
        return render_template('errors/500.html'), 500

    return app
