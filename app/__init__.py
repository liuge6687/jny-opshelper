import os

from flask import Flask, render_template

from .config import config
from .extensions import db, login_manager, migrate
from .models import AlertRule, Role, User


DEFAULT_ROLES = {
    'admin': 'Cluster administrator',
    'operator': 'Operation engineer',
    'viewer': 'Read-only operator',
}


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
    from .blueprints.docker.routes import bp as docker_bp
    from .blueprints.monitor.routes import bp as monitor_bp
    from .blueprints.k8s.routes import bp as k8s_bp
    from .blueprints.terminal.routes import bp as terminal_bp
    from .blueprints.audit.routes import bp as audit_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(system_bp)
    app.register_blueprint(docker_bp)
    app.register_blueprint(monitor_bp)
    app.register_blueprint(k8s_bp)
    app.register_blueprint(terminal_bp)
    app.register_blueprint(audit_bp)

    with app.app_context():
        db.create_all()
        _ensure_roles_and_permissions()
        _ensure_default_alert_rules(app)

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
