from datetime import datetime, timedelta, timezone

from app.extensions import db
from app.models import AuditLog, User


def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


def _seed_rbac_audit_rows(app):
    with app.app_context():
        admin = User.query.filter_by(username='admin').first()
        operator = User.query.filter_by(username='operator').first()

        rows = [
            AuditLog(
                user_id=admin.id,
                username='admin',
                action='rbac.check',
                target='resource.delete',
                namespace='dev',
                result='success',
                created_at=datetime.now(timezone.utc) - timedelta(hours=1),
            ),
            AuditLog(
                user_id=admin.id,
                username='admin',
                action='rbac.check',
                target='resource.delete',
                namespace='dev',
                result='failed',
                created_at=datetime.now(timezone.utc) - timedelta(hours=1),
            ),
            AuditLog(
                user_id=operator.id,
                username='operator',
                action='rbac.check',
                target='container.terminal.exec',
                namespace='prod',
                result='success',
                created_at=datetime.now(timezone.utc) - timedelta(hours=2),
            ),
            AuditLog(
                user_id=operator.id,
                username='operator',
                action='rbac.check',
                target='resource.yaml.modify,resource.batch.operate',
                namespace='prod',
                result='failed',
                created_at=datetime.now(timezone.utc) - timedelta(hours=2),
            ),
            # Non-RBAC action should be excluded.
            AuditLog(
                user_id=admin.id,
                username='admin',
                action='terminal.exec',
                target='kubectl get pods',
                namespace='dev',
                result='success',
                created_at=datetime.now(timezone.utc) - timedelta(hours=1),
            ),
            # Out of default 24h window.
            AuditLog(
                user_id=admin.id,
                username='admin',
                action='rbac.check',
                target='resource.read',
                namespace='default',
                result='success',
                created_at=datetime.now(timezone.utc) - timedelta(hours=48),
            ),
        ]
        db.session.add_all(rows)
        db.session.commit()


def test_rbac_stats_summary(client, seed_users, app):
    _seed_rbac_audit_rows(app)
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])

    response = client.get('/audit/api/stats/summary?hours=24')
    assert response.status_code == 200
    data = response.get_json()
    assert data['success_count'] == 2
    assert data['failed_count'] == 2
    assert data['total_count'] == 4


def test_rbac_stats_grouping_and_charts(client, seed_users, app):
    _seed_rbac_audit_rows(app)
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])

    response = client.get('/audit/api/stats?hours=24')
    assert response.status_code == 200
    data = response.get_json()

    assert data['summary'] == {'success_count': 2, 'failed_count': 2, 'total_count': 4}

    perm_items = {item['permission_code']: item for item in data['by_permission']}
    assert perm_items['resource.delete']['total_count'] == 2
    assert perm_items['container.terminal.exec']['success_count'] == 1
    assert perm_items['resource.yaml.modify']['failed_count'] == 1
    assert perm_items['resource.batch.operate']['failed_count'] == 1

    user_items = {item['username']: item for item in data['by_user']}
    assert user_items['admin']['total_count'] == 2
    assert user_items['operator']['total_count'] == 2

    namespace_items = {item['namespace']: item for item in data['by_namespace']}
    assert namespace_items['dev']['total_count'] == 2
    assert namespace_items['prod']['total_count'] == 2

    charts = data['charts']
    assert charts['result_pie']['labels'] == ['success', 'failed']
    assert charts['result_pie']['series'] == [2, 2]
    assert 'permission_bar' in charts
    assert 'user_bar' in charts
    assert 'namespace_bar' in charts


def test_rbac_timeseries_and_failures_api(client, seed_users, app):
    _seed_rbac_audit_rows(app)
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])

    ts_response = client.get('/audit/api/stats/timeseries?hours=24&bucket=1h')
    assert ts_response.status_code == 200
    ts_payload = ts_response.get_json()
    assert ts_payload['success'] is True
    assert ts_payload['meta']['bucket_minutes'] == 60
    assert len(ts_payload['data']) >= 1

    fail_response = client.get('/audit/api/stats/failures?hours=24&limit=10&code=RBAC_FORBIDDEN')
    assert fail_response.status_code == 200
    fail_payload = fail_response.get_json()
    assert fail_payload['success'] is True
    assert fail_payload['meta']['code'] == 'RBAC_FORBIDDEN'
    assert fail_payload['meta']['total'] >= 0


def test_audit_dashboard_page(client, seed_users):
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])
    response = client.get('/audit/dashboard')
    assert response.status_code == 200
    assert b'stats/timeseries' in response.data
    assert b'failures' in response.data
