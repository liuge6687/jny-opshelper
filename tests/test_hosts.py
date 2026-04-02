import os
import sqlite3
import uuid

from app import create_app
from app.extensions import db
from app.models import Host, User
from app.utils.security import hash_password


def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


def test_host_index_allows_viewer_read(client, seed_users):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    response = client.get('/hosts/')

    assert response.status_code == 200
    assert '主机管理'.encode('utf-8') in response.data


def test_host_create_update_toggle_for_operator(client, seed_users):
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    create_response = client.post(
        '/hosts/create',
        data={
            'name': 'web-prod-01',
            'hostname': '10.0.0.21',
            'port': '22',
            'username': 'root',
            'auth_type': 'password',
            'ssh_password': 'initial-secret',
            'environment': 'prod',
            'tags': 'prod,web',
            'description': 'primary web node',
            'status': 'online',
            'is_active': 'on',
        },
        follow_redirects=True,
    )

    assert create_response.status_code == 200
    with client.application.app_context():
        host = Host.query.filter_by(name='web-prod-01').first()
        assert host is not None
        host_id = host.id
        assert host.hostname == '10.0.0.21'
        assert host.is_active is True
        assert host.ssh_password == 'initial-secret'
        assert host.ssh_password_encrypted != 'initial-secret'

    update_response = client.post(
        f'/hosts/{host_id}/update',
        data={
            'name': 'web-prod-01',
            'hostname': '10.0.0.31',
            'port': '2222',
            'username': 'ops',
            'auth_type': 'key',
            'environment': 'staging',
            'tags': 'staging,web',
            'description': 'updated node',
            'status': 'maintenance',
            'ssh_private_key': '-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----',
            'is_active': 'on',
        },
        follow_redirects=True,
    )

    assert update_response.status_code == 200
    with client.application.app_context():
        host = db.session.get(Host, host_id)
        assert host.hostname == '10.0.0.31'
        assert host.port == 2222
        assert host.username == 'ops'
        assert host.auth_type == 'key'
        assert host.environment == 'staging'
        assert host.status == 'maintenance'
        assert host.ssh_password == 'initial-secret'
        assert host.ssh_private_key_encrypted

    toggle_response = client.post(
        f'/hosts/{host_id}/toggle-active',
        data={},
        follow_redirects=True,
    )

    assert toggle_response.status_code == 200
    with client.application.app_context():
        host = db.session.get(Host, host_id)
        assert host.is_active is False


def test_host_write_denied_for_viewer(client, seed_users):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    response = client.post(
        '/hosts/create',
        data={
            'name': 'viewer-node',
            'hostname': '10.0.0.99',
            'port': '22',
            'environment': 'prod',
            'status': 'online',
        },
    )

    assert response.status_code == 403
    with client.application.app_context():
        assert Host.query.filter_by(name='viewer-node').first() is None


def test_host_delete_requires_admin(client, seed_users):
    with client.application.app_context():
        host = Host(
            name='db-prod-01',
            hostname='10.0.0.41',
            port=22,
            username='root',
            auth_type='password',
            environment='prod',
            status='online',
            is_active=True,
        )
        db.session.add(host)
        db.session.commit()
        host_id = host.id

    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])
    denied_response = client.post(f'/hosts/{host_id}/delete')
    assert denied_response.status_code == 403

    client.get('/auth/logout', follow_redirects=True)
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])

    delete_response = client.post(f'/hosts/{host_id}/delete', follow_redirects=True)
    assert delete_response.status_code == 200

    with client.application.app_context():
        assert db.session.get(Host, host_id) is None


def test_host_ssh_test_updates_status_and_last_check(client, seed_users, monkeypatch):
    with client.application.app_context():
        host = Host(
            name='ssh-node',
            hostname='10.0.0.50',
            port=22,
            username='root',
            auth_type='password',
            environment='prod',
            status='maintenance',
            is_active=True,
        )
        host.ssh_password = 'ssh-pass'
        db.session.add(host)
        db.session.commit()
        host_id = host.id

    monkeypatch.setattr(
        'app.blueprints.hosts.routes.ssh_client.test_ssh_connection',
        lambda host, timeout=5: {'ok': True, 'latency_ms': 42, 'message': f'connected:{host.hostname}'},
    )
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    response = client.post(f'/hosts/{host_id}/test-ssh', follow_redirects=True)

    assert response.status_code == 200
    with client.application.app_context():
        host = db.session.get(Host, host_id)
        assert host.status == 'online'
        assert host.last_latency_ms == 42
        assert host.last_check_at is not None
        assert host.last_error is None


def test_host_ssh_test_failure_marks_host_offline(client, seed_users, monkeypatch):
    with client.application.app_context():
        host = Host(
            name='ssh-fail-node',
            hostname='10.0.0.51',
            port=22,
            username='root',
            auth_type='password',
            environment='prod',
            status='online',
            is_active=True,
        )
        host.ssh_password = 'ssh-pass'
        db.session.add(host)
        db.session.commit()
        host_id = host.id

    monkeypatch.setattr(
        'app.blueprints.hosts.routes.ssh_client.test_ssh_connection',
        lambda _host, timeout=5: {'ok': False, 'error': 'auth failed', 'message': 'auth failed'},
    )
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    response = client.post(f'/hosts/{host_id}/test-ssh', follow_redirects=True)

    assert response.status_code == 200
    with client.application.app_context():
        host = db.session.get(Host, host_id)
        assert host.status == 'offline'
        assert host.last_error == 'auth failed'


def test_legacy_hosts_table_is_auto_upgraded():
    temp_name = f'instance\\legacy-hosts-{uuid.uuid4().hex}.db'
    try:
        db_path = os.path.abspath(temp_name)
        conn = sqlite3.connect(db_path)
        conn.execute(
            """
            CREATE TABLE hosts (
                id INTEGER PRIMARY KEY,
                name VARCHAR(128) NOT NULL UNIQUE,
                hostname VARCHAR(255) NOT NULL,
                port INTEGER NOT NULL DEFAULT 22,
                username VARCHAR(64),
                auth_type VARCHAR(32) NOT NULL DEFAULT 'password',
                environment VARCHAR(32) NOT NULL DEFAULT 'prod',
                tags VARCHAR(255),
                description VARCHAR(255),
                status VARCHAR(16) NOT NULL DEFAULT 'online',
                is_active BOOLEAN NOT NULL DEFAULT 1,
                created_at DATETIME,
                updated_at DATETIME
            )
            """
        )
        conn.commit()
        conn.close()

        app = create_app(
            {
                'TESTING': True,
                'WTF_CSRF_ENABLED': False,
                'SQLALCHEMY_DATABASE_URI': f'sqlite:///{db_path}',
            }
        )

        with app.app_context():
            user = User(username='legacyadmin', password_hash=hash_password('legacypass'), role='admin')
            db.session.add(user)
            db.session.commit()

            host = Host(
                name='legacy-node',
                hostname='10.0.0.61',
                port=22,
                username='root',
                auth_type='password',
                environment='prod',
                status='online',
                is_active=True,
            )
            db.session.add(host)
            db.session.commit()
            saved = Host.query.filter_by(name='legacy-node').first()
            assert saved is not None

        client = app.test_client()
        client.post(
            '/auth/login',
            data={'username': 'legacyadmin', 'password': 'legacypass'},
            follow_redirects=True,
        )
        response = client.get('/hosts/')
        assert response.status_code == 200
    finally:
        try:
            db.session.remove()
        except Exception:
            pass
        try:
            os.remove(temp_name)
        except OSError:
            pass
