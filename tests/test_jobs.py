from app.extensions import db
from app.models import JobTemplate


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
    assert any(item['code'] == 'pod_health_scan' for item in tmpl_payload['data'])

    run_response = client.post('/jobs/run', json={'template_code': 'pod_health_scan', 'params': {'namespace': 'dev'}})
    assert run_response.status_code == 200
    run_payload = run_response.get_json()
    assert run_payload['success'] is True
    assert run_payload['data']['status'] == 'success'
    assert run_payload['data']['template_code'] == 'pod_health_scan'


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
            'params': {'namespace': 'default'},
        },
    )
    assert schedule_response.status_code == 200
    assert schedule_response.get_json()['success'] is True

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
