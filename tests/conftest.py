import pytest
from app import _ensure_default_job_templates, _ensure_rbac_core_data, _ensure_roles_and_permissions, create_app
from app.extensions import db
from app.models import User
from app.utils.security import hash_password


@pytest.fixture
def app():
    app = create_app(
        {
            'TESTING': True,
            'WTF_CSRF_ENABLED': False,
            'SQLALCHEMY_DATABASE_URI': 'sqlite:///:memory:',
        }
    )

    with app.app_context():
        db.drop_all()
        db.create_all()
        _ensure_roles_and_permissions()
        _ensure_rbac_core_data()
        _ensure_default_job_templates()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def seed_users(app):
    users = {
        'admin': {'username': 'admin', 'password': 'adminpass', 'role': 'admin'},
        'operator': {'username': 'operator', 'password': 'operatorpass', 'role': 'operator'},
        'viewer': {'username': 'viewer', 'password': 'viewerpass', 'role': 'viewer'},
    }

    with app.app_context():
        for user in users.values():
            db.session.add(
                User(
                    username=user['username'],
                    password_hash=hash_password(user['password']),
                    role=user['role'],
                )
            )
        db.session.commit()

    return users
