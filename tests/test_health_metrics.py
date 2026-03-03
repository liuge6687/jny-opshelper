def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


def test_health_endpoints(client):
    live = client.get('/health/live')
    assert live.status_code == 200
    live_payload = live.get_json()
    assert live_payload['status'] == 'ok'

    ready = client.get('/health/ready')
    assert ready.status_code == 200
    ready_payload = ready.get_json()
    assert ready_payload['status'] == 'ready'
    assert ready_payload['checks']['database'] == 'ok'


def test_metrics_summary_for_admin(client, seed_users):
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])

    # Generate some traffic samples.
    client.get('/monitor/api')
    client.get('/audit/api/stats/summary')
    client.get('/k8s/nodes')

    response = client.get('/metrics/summary?minutes=60&top=5')
    assert response.status_code == 200
    payload = response.get_json()
    assert payload['success'] is True
    assert payload['data']['sample_count'] >= 1
    assert 'p95_ms' in payload['data']
    assert isinstance(payload['data']['top_paths'], list)
