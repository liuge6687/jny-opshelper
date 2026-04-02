from app.blueprints.monitor import routes as monitor_routes
from app.extensions import db
from app.models import Host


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
