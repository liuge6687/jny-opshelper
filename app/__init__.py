import os
from flask import Flask, render_template
from .config import Config
from .extensions import db, login_manager
from .models import User


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.instance_path, exist_ok=True)

    db.init_app(app)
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
