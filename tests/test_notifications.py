import json
import sqlite3
import uuid
from pathlib import Path
import shutil

from app import create_app
from app.extensions import db
from app.models import Alert, AlertRule, Host, NotificationChannel, NotificationLog
from app.utils.alert_service import AlertService
from app.utils.notification_service import NotificationService
from sqlalchemy import inspect


def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


class _DummyResponse:
    def __init__(self, body='{"errcode":0,"errmsg":"ok"}', status=200):
        self._body = body.encode('utf-8')
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def getcode(self):
        return self.status

    def read(self):
        return self._body


def test_secret_fields_are_encrypted_at_rest(app):
    with app.app_context():
        host = Host(
            name='secure-host',
            hostname='10.0.0.51',
            port=22,
            username='root',
            auth_type='password',
            environment='prod',
            status='online',
            is_active=True,
        )
        host.ssh_password = 'S3cret!pass'

        channel = NotificationChannel(
            name='wecom-secure',
            channel_type='wecom_webhook',
            events=['firing'],
            enabled=True,
        )
        channel.webhook_url = 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key'

        db.session.add(host)
        db.session.add(channel)
        db.session.commit()

        saved_host = Host.query.filter_by(name='secure-host').first()
        saved_channel = NotificationChannel.query.filter_by(name='wecom-secure').first()

        assert saved_host.ssh_password_encrypted
        assert saved_host.ssh_password_encrypted != 'S3cret!pass'
        assert saved_host.ssh_password == 'S3cret!pass'

        assert saved_channel.webhook_url_encrypted
        assert 'test-key' not in saved_channel.webhook_url_encrypted
        assert saved_channel.webhook_url.endswith('test-key')
        assert saved_channel.webhook_url_masked()


def test_admin_can_create_and_test_notification_channel(client, seed_users, monkeypatch):
    sent = {}

    def _fake_urlopen(req, timeout=0):
        sent['url'] = req.full_url
        sent['timeout'] = timeout
        sent['payload'] = json.loads(req.data.decode('utf-8'))
        return _DummyResponse()

    monkeypatch.setattr('app.utils.notification_service.request.urlopen', _fake_urlopen)
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])

    create_response = client.post(
        '/monitor/notifications/create',
        data={
            'name': 'wecom-prod',
            'channel_type': 'wecom_webhook',
            'webhook_url': 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key',
            'keyword': '[生产告警]',
            'mention_mobile_list': '13800000000,13900000000',
            'description': 'prod channel',
            'events': ['firing', 'resolved'],
            'enabled': 'on',
        },
        follow_redirects=True,
    )

    assert create_response.status_code == 200
    with client.application.app_context():
        channel = NotificationChannel.query.filter_by(name='wecom-prod').first()
        assert channel is not None
        channel_id = channel.id

    test_response = client.post(
        f'/monitor/notifications/{channel_id}/test',
        follow_redirects=True,
    )
    assert test_response.status_code == 200
    assert sent['url'].endswith('test-key')
    assert sent['timeout'] == 5
    assert sent['payload']['msgtype'] == 'text'

    with client.application.app_context():
        logs = NotificationLog.query.filter_by(channel_id=channel_id).all()
        assert len(logs) == 1
        assert logs[0].status == 'success'
        assert logs[0].event_type == 'test'


def test_alert_notifications_fire_and_resolve(app, monkeypatch):
    sent_payloads = []

    def _fake_urlopen(req, timeout=0):
        sent_payloads.append(json.loads(req.data.decode('utf-8')))
        return _DummyResponse()

    monkeypatch.setattr('app.utils.notification_service.request.urlopen', _fake_urlopen)

    with app.app_context():
        channel = NotificationChannel(
            name='wecom-alerts',
            channel_type='wecom_webhook',
            events=['firing', 'resolved'],
            enabled=True,
        )
        channel.webhook_url = 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=alert-key'
        db.session.add(channel)

        rule = AlertRule(
            name='cpu-notify-test',
            description='cpu notify test',
            metric_type='cpu',
            operator='>=',
            threshold=80,
            duration=60,
            level='warning',
            level_value=2,
            enabled=True,
            notify_channels=['wecom-alerts'],
        )
        db.session.add(rule)
        db.session.commit()

        alerts = AlertService.check_node_metrics(
            node_name='node-a',
            metrics={'cpu_usage_percent': 91.5, 'memory_usage_percent': 20, 'disk_usage_percent': 20},
        )
        assert len(alerts) == 1

        active_alert = Alert.query.filter_by(target='node-a', status='firing').first()
        assert active_alert is not None

        AlertService.check_node_metrics(
            node_name='node-a',
            metrics={'cpu_usage_percent': 10, 'memory_usage_percent': 20, 'disk_usage_percent': 20},
        )

        resolved_alert = Alert.query.filter_by(target='node-a', status='resolved').first()
        assert resolved_alert is not None

        logs = NotificationLog.query.order_by(NotificationLog.id.asc()).all()
        assert len(logs) == 2
        assert logs[0].event_type == 'firing'
        assert logs[0].status == 'success'
        assert logs[1].event_type == 'resolved'
        assert logs[1].status == 'success'
        assert len(sent_payloads) == 2
        assert '【告警触发】' in sent_payloads[0]['text']['content']
        assert '【告警恢复】' in sent_payloads[1]['text']['content']


def test_notification_page_requires_admin(client, seed_users):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    response = client.get('/monitor/notifications')

    assert response.status_code == 403


def test_legacy_notification_schema_is_upgraded():
    workdir = Path('instance') / f'legacy-notify-{uuid.uuid4().hex}'
    workdir.mkdir(parents=True, exist_ok=True)
    db_path = (workdir / 'legacy-notify.db').resolve()
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE notification_channels (
                id INTEGER PRIMARY KEY,
                name VARCHAR(128) NOT NULL,
                channel_type VARCHAR(32) NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE notification_logs (
                id INTEGER PRIMARY KEY,
                channel_id INTEGER NOT NULL,
                event_type VARCHAR(32) NOT NULL,
                status VARCHAR(16) NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE alert_rules (
                id INTEGER PRIMARY KEY,
                name VARCHAR(128) NOT NULL,
                description VARCHAR(256),
                metric_type VARCHAR(32) NOT NULL,
                target VARCHAR(128),
                operator VARCHAR(8) NOT NULL,
                threshold FLOAT NOT NULL,
                duration INTEGER,
                level VARCHAR(16) NOT NULL,
                level_value INTEGER,
                enabled BOOLEAN
            )
            """
        )
        conn.commit()
    finally:
        conn.close()

    try:
        app = create_app(
            {
                'TESTING': True,
                'SQLALCHEMY_DATABASE_URI': f"sqlite:///{db_path.as_posix()}",
                'SECRET_KEY': 'legacy-secret',
                'SECRET_ENCRYPTION_KEY': 'legacy-encryption-key',
            }
        )

        with app.app_context():
            inspector = inspect(db.engine)
            channel_columns = {col['name'] for col in inspector.get_columns('notification_channels')}
            log_columns = {col['name'] for col in inspector.get_columns('notification_logs')}
            rule_columns = {col['name'] for col in inspector.get_columns('alert_rules')}
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    assert 'webhook_url_encrypted' in channel_columns
    assert 'events' in channel_columns
    assert 'mention_mobile_list' in channel_columns
    assert 'error_message' in log_columns
    assert 'request_payload' in log_columns
    assert 'notify_channels' in rule_columns


def test_notification_key_mismatch_does_not_raise():
    workdir = Path('instance') / f'notification-key-mismatch-{uuid.uuid4().hex}'
    workdir.mkdir(parents=True, exist_ok=True)
    db_path = (workdir / 'notification-key-mismatch.db').resolve()
    db_uri = f"sqlite:///{db_path.as_posix()}"

    try:
        app_one = create_app(
            {
                'TESTING': True,
                'SQLALCHEMY_DATABASE_URI': db_uri,
                'SECRET_KEY': 'app-secret',
                'SECRET_ENCRYPTION_KEY': 'key-one',
            }
        )
        with app_one.app_context():
            channel = NotificationChannel(
                name='wecom-key-a',
                channel_type='wecom_webhook',
                events=['test'],
                enabled=True,
            )
            channel.webhook_url = 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key'
            db.session.add(channel)
            db.session.commit()
            channel_id = channel.id

        app_two = create_app(
            {
                'TESTING': True,
                'SQLALCHEMY_DATABASE_URI': db_uri,
                'SECRET_KEY': 'app-secret',
                'SECRET_ENCRYPTION_KEY': 'key-two',
            }
        )
        with app_two.app_context():
            channel = db.session.get(NotificationChannel, channel_id)

            assert channel is not None
            assert channel.webhook_url_masked() == '[encrypted-unavailable]'
            assert NotificationService.send_test_message(channel_id) is False

            log = NotificationLog.query.filter_by(channel_id=channel_id).order_by(NotificationLog.id.desc()).first()
            assert log is not None
            assert log.status == 'failed'
            assert 'different key' in log.error_message
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
