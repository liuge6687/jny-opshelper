from app.blueprints.monitor import routes as monitor_routes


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
