from app.blueprints.monitor import routes as monitor_routes
from app.extensions import db
from app.models import Alert, AlertRule, Host, NodeMetric, NotificationChannel, NotificationLog, SystemConfig
from app.utils.host_monitor_scheduler import run_host_monitor_cycle


def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


def test_monitor_api_returns_metrics(client, seed_users, monkeypatch):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    monkeypatch.setattr(
        monitor_routes,
        'get_metrics',
        lambda: {
            'cpu': 12.5,
            'memory': 41.2,
            'disk': 67.8,
            'net_sent': 100,
            'net_recv': 200,
        },
    )

    response = client.get('/monitor/api')
    assert response.status_code == 200
    assert response.get_json() == {
        'cpu': 12.5,
        'memory': 41.2,
        'disk': 67.8,
        'net_sent': 100,
        'net_recv': 200,
    }


def test_monitor_host_apis_return_managed_hosts(client, seed_users):
    with client.application.app_context():
        db.session.add_all(
            [
                Host(
                    name='web-01',
                    hostname='10.0.0.21',
                    port=22,
                    username='root',
                    auth_type='password',
                    environment='prod',
                    status='online',
                    is_active=True,
                    last_latency_ms=23,
                ),
                Host(
                    name='db-01',
                    hostname='10.0.0.22',
                    port=22,
                    username='root',
                    auth_type='password',
                    environment='prod',
                    status='offline',
                    is_active=False,
                    last_error='connection refused',
                ),
            ]
        )
        db.session.commit()

    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    list_response = client.get('/monitor/api/hosts')
    assert list_response.status_code == 200
    items = list_response.get_json()['items']
    assert len(items) == 2
    assert items[0]['name'] == 'db-01'
    assert items[1]['name'] == 'web-01'

    host_id = items[1]['id']
    detail_response = client.get(f'/monitor/api/hosts/{host_id}')
    assert detail_response.status_code == 200
    detail = detail_response.get_json()['item']
    assert detail['name'] == 'web-01'
    assert detail['last_latency_ms'] == 23


def test_monitor_host_detail_404_for_missing_host(client, seed_users):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    response = client.get('/monitor/api/hosts/9999')

    assert response.status_code == 404


def test_monitor_host_metrics_returns_remote_usage(client, seed_users, monkeypatch):
    with client.application.app_context():
        host = Host(
            name='vm-01',
            hostname='10.0.0.10',
            port=22,
            username='root',
            auth_type='password',
            environment='prod',
            status='online',
            is_active=True,
        )
        host.ssh_password = 'secret'
        db.session.add(host)
        db.session.commit()
        host_id = host.id

    monkeypatch.setattr(
        monitor_routes.ssh_client,
        'get_linux_host_metrics',
        lambda _host: {
            'ok': True,
            'checked_at': '2026-04-01T12:00:00+00:00',
            'latency_ms': 88,
            'metrics': {
                'cpu': 21.5,
                'memory': 43.2,
                'memory_used_mb': 1768.0,
                'memory_total_mb': 4096.0,
                'disk': 58.1,
                'disk_used_bytes': 123456789,
                'disk_total_bytes': 234567890,
                'remote_hostname': 'vm-01',
            },
        },
    )

    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    response = client.get(f'/monitor/api/hosts/{host_id}/metrics')

    assert response.status_code == 200
    payload = response.get_json()
    assert payload['ok'] is True
    assert payload['metrics']['cpu'] == 21.5
    assert payload['metrics']['memory'] == 43.2
    assert payload['metrics']['disk'] == 58.1
    assert payload['host']['name'] == 'vm-01'


def test_monitor_host_metrics_persists_alertable_remote_snapshot(client, seed_users, monkeypatch):
    sent_payloads = []

    class _DummyResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def getcode(self):
            return self.status

        def read(self):
            return b'{"errcode":0,"errmsg":"ok"}'

    def _fake_urlopen(req, timeout=0):
        sent_payloads.append(req.data.decode('utf-8'))
        return _DummyResponse()

    with client.application.app_context():
        host = Host(
            name='vm-alert',
            hostname='10.0.0.10',
            port=22,
            username='root',
            auth_type='password',
            environment='prod',
            status='offline',
            is_active=True,
        )
        host.ssh_password = 'secret'
        db.session.add(host)

        channel = NotificationChannel(
            name='wecom-monitor',
            channel_type='wecom_webhook',
            events=['firing'],
            enabled=True,
        )
        channel.webhook_url = 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key'
        db.session.add(channel)

        rule = AlertRule(
            name='memory-remote-route-test',
            description='remote memory alert',
            metric_type='memory',
            operator='>=',
            threshold=90,
            duration=60,
            level='warning',
            level_value=2,
            enabled=True,
            notify_channels=['wecom-monitor'],
        )
        db.session.add(rule)
        db.session.commit()
        host_id = host.id

    monkeypatch.setattr('app.utils.notification_service.request.urlopen', _fake_urlopen)
    monkeypatch.setattr(
        monitor_routes.ssh_client,
        'get_linux_host_metrics',
        lambda _host: {
            'ok': True,
            'checked_at': '2026-04-01T12:00:00+00:00',
            'latency_ms': 88,
            'metrics': {
                'cpu': 21.5,
                'memory': 91.2,
                'memory_used_mb': 3735.6,
                'memory_total_mb': 4096.0,
                'disk': 58.1,
                'disk_used_bytes': 123456789,
                'disk_total_bytes': 234567890,
                'remote_hostname': 'vm-alert',
            },
        },
    )

    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    response = client.get(f'/monitor/api/hosts/{host_id}/metrics')

    assert response.status_code == 200
    payload = response.get_json()
    assert payload['ok'] is True
    assert payload['metrics']['memory'] == 91.2
    assert payload['host']['status'] == 'online'
    assert payload['host']['last_latency_ms'] == 88
    assert payload['host']['last_error'] is None
    assert payload['host']['last_check_at'].startswith('2026-04-01T12:00:00')

    with client.application.app_context():
        metric = NodeMetric.query.filter_by(node_name='vm-alert').order_by(NodeMetric.id.desc()).first()
        assert metric is not None
        assert metric.memory_usage_percent == 91.2

        alert = Alert.query.filter_by(target='vm-alert', status='firing').first()
        assert alert is not None
        assert alert.metric_value == 91.2

        log = NotificationLog.query.order_by(NotificationLog.id.desc()).first()
        assert log is not None
        assert log.event_type == 'firing'
        assert log.status == 'success'

    assert len(sent_payloads) == 1


def test_monitor_host_metrics_returns_error_when_remote_collection_fails(client, seed_users, monkeypatch):
    with client.application.app_context():
        host = Host(
            name='vm-fail',
            hostname='10.0.0.11',
            port=22,
            username='root',
            auth_type='password',
            environment='prod',
            status='online',
            is_active=True,
        )
        host.ssh_password = 'secret'
        db.session.add(host)
        db.session.commit()
        host_id = host.id

    monkeypatch.setattr(
        monitor_routes.ssh_client,
        'get_linux_host_metrics',
        lambda _host: {'ok': False, 'error': 'auth failed', 'checked_at': '2026-04-01T12:00:00+00:00'},
    )

    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    response = client.get(f'/monitor/api/hosts/{host_id}/metrics')

    assert response.status_code == 502
    payload = response.get_json()
    assert payload['ok'] is False
    assert payload['error'] == 'auth failed'

    with client.application.app_context():
        host = db.session.get(Host, host_id)
        assert host.status == 'offline'
        assert host.last_error == 'auth failed'
        assert host.last_check_at is not None


def test_admin_can_update_host_poller_settings(client, seed_users):
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])

    response = client.post(
        '/monitor/poller/update',
        data={
            'interval_seconds': '180',
            'enabled': 'on',
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    with client.application.app_context():
        enabled = SystemConfig.query.filter_by(key='host_metrics_poller_enabled').first()
        interval = SystemConfig.query.filter_by(key='host_metrics_poller_interval_seconds').first()
        assert enabled is not None
        assert enabled.value == '1'
        assert interval is not None
        assert interval.value == '180'


def test_admin_can_run_host_poller_now(client, seed_users, monkeypatch):
    monkeypatch.setattr(monitor_routes, 'trigger_host_monitor_cycle_async', lambda: True)

    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])
    response = client.post('/monitor/poller/run', data={}, follow_redirects=True)

    assert response.status_code == 200


def test_host_poller_cycle_persists_metrics_and_notifications(app, monkeypatch):
    sent_payloads = []

    class _DummyResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def getcode(self):
            return self.status

        def read(self):
            return b'{"errcode":0,"errmsg":"ok"}'

    def _fake_urlopen(req, timeout=0):
        sent_payloads.append(req.data.decode('utf-8'))
        return _DummyResponse()

    with app.app_context():
        host = Host(
            name='vm-poller',
            hostname='10.0.0.10',
            port=22,
            username='root',
            auth_type='password',
            environment='prod',
            status='offline',
            is_active=True,
        )
        host.ssh_password = 'secret'
        db.session.add(host)

        channel = NotificationChannel(
            name='wecom-poller',
            channel_type='wecom_webhook',
            events=['firing'],
            enabled=True,
        )
        channel.webhook_url = 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key'
        db.session.add(channel)

        rule = AlertRule(
            name='memory-poller-test',
            description='poller memory alert',
            metric_type='memory',
            operator='>=',
            threshold=90,
            duration=60,
            level='warning',
            level_value=2,
            enabled=True,
            notify_channels=['wecom-poller'],
        )
        db.session.add(rule)
        db.session.commit()

    monkeypatch.setattr('app.utils.notification_service.request.urlopen', _fake_urlopen)
    monkeypatch.setattr(
        'app.utils.host_monitor_scheduler.ssh_client.get_linux_host_metrics',
        lambda _host, timeout=8: {
            'ok': True,
            'checked_at': '2026-04-03T08:00:00+00:00',
            'latency_ms': 66,
            'metrics': {
                'cpu': 18.5,
                'memory': 92.4,
                'memory_used_mb': 3784.0,
                'memory_total_mb': 4096.0,
                'disk': 58.1,
                'disk_used_bytes': 123456789,
                'disk_total_bytes': 234567890,
                'remote_hostname': 'vm-poller',
            },
        },
    )

    with app.app_context():
        summary = run_host_monitor_cycle(app)
        assert summary['total_hosts'] == 1
        assert summary['success_hosts'] == 1

        metric = NodeMetric.query.filter_by(node_name='vm-poller').order_by(NodeMetric.id.desc()).first()
        assert metric is not None
        assert metric.memory_usage_percent == 92.4

        alert = Alert.query.filter_by(target='vm-poller', status='firing').first()
        assert alert is not None

        log = NotificationLog.query.order_by(NotificationLog.id.desc()).first()
        assert log is not None
        assert log.status == 'success'

        last_run = SystemConfig.query.filter_by(key='host_metrics_poller_last_run_at').first()
        assert last_run is not None

    assert len(sent_payloads) == 1
