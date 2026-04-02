from app.extensions import db
from app.models import Host, JobTemplate


def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


def test_job_templates_and_run_success(client, seed_users):
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    tmpl_response = client.get('/jobs/templates')
    assert tmpl_response.status_code == 200
    tmpl_payload = tmpl_response.get_json()
    assert tmpl_payload['success'] is True
    templates = {item['code']: item for item in tmpl_payload['data']}
    assert templates['pod_health_scan']['name'] == 'Pod 健康巡检'
    assert templates['log_collection']['name'] == '日志采集'
    assert templates['configmap_change_preview']['name'] == 'ConfigMap 变更预览'
    assert templates['host_connectivity_scan']['name'] == '主机连通性巡检'

    run_response = client.post('/jobs/run', json={'template_code': 'pod_health_scan', 'params': {'namespace': 'dev'}})
    assert run_response.status_code == 200
    run_payload = run_response.get_json()
    assert run_payload['success'] is True
    assert run_payload['data']['status'] == 'success'
    assert run_payload['data']['template_code'] == 'pod_health_scan'
    assert run_payload['data']['params']['server_targets'] == ['local']


def test_job_run_supports_batch_servers(client, seed_users):
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    response = client.post(
        '/jobs/run',
        json={
            'template_code': 'log_collection',
            'params': {
                'namespace': 'prod',
                'server_targets': ['10.0.0.11', '10.0.0.12', '10.0.0.11'],
            },
        },
    )

    assert response.status_code == 200
    payload = response.get_json()
    assert payload['success'] is True
    assert payload['data']['status'] == 'success'
    assert payload['data']['params']['server_targets'] == ['10.0.0.11', '10.0.0.12']
    assert payload['data']['result_payload']['server_count'] == 2
    assert len(payload['data']['result_payload']['server_results']) == 2
    assert payload['data']['result_payload']['server_targets'] == ['10.0.0.11', '10.0.0.12']


def test_job_template_permission_denied(client, seed_users):
    with client.application.app_context():
        item = JobTemplate.query.filter_by(code='configmap_change_preview').first()
        item.required_permission = 'file.delete'
        db.session.commit()

    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    response = client.post(
        '/jobs/run',
        json={'template_code': 'configmap_change_preview', 'params': {'namespace': 'dev', 'data': {'A': '1'}}},
    )
    assert response.status_code == 403
    payload = response.get_json()
    assert payload['success'] is False
    assert payload['error']['code'] == 'JOB_TEMPLATE_PERMISSION_DENIED'


def test_job_schedule_and_history(client, seed_users):
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    schedule_response = client.post(
        '/jobs/schedule',
        json={
            'template_code': 'pod_health_scan',
            'cron_expr': '*/10 * * * *',
            'next_run_at': '2026-03-03T12:00:00Z',
            'params': {'namespace': 'default', 'server_targets': 'node-a,node-b'},
        },
    )
    assert schedule_response.status_code == 200
    schedule_payload = schedule_response.get_json()
    assert schedule_payload['success'] is True
    assert schedule_payload['data']['params']['server_targets'] == ['node-a', 'node-b']

    run_response = client.post('/jobs/run', json={'template_code': 'pod_health_scan'})
    run_id = run_response.get_json()['data']['id']

    history_response = client.get('/jobs/history?page=1&per_page=10')
    assert history_response.status_code == 200
    history_payload = history_response.get_json()
    assert history_payload['success'] is True
    assert history_payload['meta']['total'] >= 1

    detail_response = client.get(f'/jobs/{run_id}')
    assert detail_response.status_code == 200
    detail_payload = detail_response.get_json()
    assert detail_payload['success'] is True
    assert detail_payload['data']['id'] == run_id


def test_job_rejects_invalid_server_targets(client, seed_users):
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    response = client.post(
        '/jobs/run',
        json={'template_code': 'pod_health_scan', 'params': {'server_targets': {'host': 'node-a'}}},
    )

    assert response.status_code == 400
    payload = response.get_json()
    assert payload['success'] is False
    assert payload['error']['code'] == 'JOB_PARAMS_INVALID'


class _SocketSuccess:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def test_host_connectivity_scan_uses_managed_hosts(client, seed_users, monkeypatch):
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
                    status='maintenance',
                    is_active=True,
                ),
                Host(
                    name='db-01',
                    hostname='10.0.0.22',
                    port=22,
                    username='root',
                    auth_type='password',
                    environment='prod',
                    status='maintenance',
                    is_active=True,
                ),
            ]
        )
        db.session.commit()

    def _fake_connect(addr, timeout=0):
        host, _port = addr
        if host == '10.0.0.21':
            return _SocketSuccess()
        raise OSError('connection refused')

    monkeypatch.setattr('app.utils.job_executor.socket.create_connection', _fake_connect)
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    response = client.post('/jobs/run', json={'template_code': 'host_connectivity_scan', 'params': {}})

    assert response.status_code == 200
    payload = response.get_json()
    assert payload['success'] is True
    assert payload['data']['template_code'] == 'host_connectivity_scan'
    assert payload['data']['params']['server_targets'] == ['db-01', 'web-01']
    assert payload['data']['result_payload']['server_count'] == 2
    assert payload['data']['result_payload']['reachable_count'] == 1
    assert payload['data']['result_payload']['unreachable_count'] == 1

    with client.application.app_context():
        web_host = Host.query.filter_by(name='web-01').first()
        db_host = Host.query.filter_by(name='db-01').first()
        assert web_host.status == 'online'
        assert db_host.status == 'offline'
        assert web_host.last_check_at is not None
        assert web_host.last_latency_ms is not None
        assert web_host.last_error is None
        assert db_host.last_check_at is not None
        assert db_host.last_error == 'connection refused'


def test_host_connectivity_scan_requires_managed_hosts(client, seed_users):
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    response = client.post('/jobs/run', json={'template_code': 'host_connectivity_scan', 'params': {}})

    assert response.status_code == 500
    payload = response.get_json()
    assert payload['success'] is False
    assert payload['error']['code'] == 'JOB_EXECUTION_FAILED'


def test_host_connectivity_scan_supports_50_managed_hosts(client, seed_users, monkeypatch):
    with client.application.app_context():
        hosts = []
        for index in range(1, 51):
            hosts.append(
                Host(
                    name=f'node-{index:02d}',
                    hostname=f'10.0.1.{index}',
                    port=22,
                    username='root',
                    auth_type='password',
                    environment='prod',
                    status='maintenance',
                    is_active=True,
                )
            )
        db.session.add_all(hosts)
        db.session.commit()

    def _fake_connect(addr, timeout=0):
        return _SocketSuccess()

    monkeypatch.setattr('app.utils.job_executor.socket.create_connection', _fake_connect)
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    response = client.post('/jobs/run', json={'template_code': 'host_connectivity_scan', 'params': {}})

    assert response.status_code == 200
    payload = response.get_json()
    assert payload['success'] is True
    assert payload['data']['result_payload']['server_count'] == 50
    assert payload['data']['result_payload']['reachable_count'] == 50
    assert payload['data']['result_payload']['unreachable_count'] == 0
    assert payload['data']['result_payload']['worker_count'] >= 1
    assert len(payload['data']['result_payload']['server_results']) == 50

    with client.application.app_context():
        assert Host.query.filter_by(status='online', is_active=True).count() == 50
        assert Host.query.filter(Host.last_check_at.isnot(None)).count() == 50
