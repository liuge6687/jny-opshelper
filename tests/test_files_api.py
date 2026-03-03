import io

from app.extensions import db
from app.models import AuditLog, FileAcl, RbacRole


def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


def _prepare_acl_paths(app, tmp_path):
    root = tmp_path / 'files-api'
    ops_dir = root / 'ops'
    viewer_dir = root / 'viewer'
    ops_dir.mkdir(parents=True, exist_ok=True)
    viewer_dir.mkdir(parents=True, exist_ok=True)
    (ops_dir / 'ops.txt').write_text('ops-data', encoding='utf-8')
    (viewer_dir / 'viewer.txt').write_text('viewer-data', encoding='utf-8')

    with app.app_context():
        roles = {
            role.code: role
            for role in RbacRole.query.filter(
                RbacRole.code.in_(['super_admin', 'ops_engineer', 'read_only'])
            ).all()
        }
        FileAcl.query.delete()
        db.session.add_all(
            [
                FileAcl(
                    role_id=roles['super_admin'].id,
                    base_path=str(root),
                    can_read=True,
                    can_write=True,
                    can_delete=True,
                ),
                FileAcl(
                    role_id=roles['ops_engineer'].id,
                    base_path=str(ops_dir),
                    can_read=True,
                    can_write=True,
                    can_delete=False,
                ),
                FileAcl(
                    role_id=roles['read_only'].id,
                    base_path=str(viewer_dir),
                    can_read=True,
                    can_write=False,
                    can_delete=False,
                ),
            ]
        )
        db.session.commit()

    return root, ops_dir, viewer_dir


def test_ops_file_read_write_and_upload(client, seed_users, app, tmp_path):
    _, ops_dir, _ = _prepare_acl_paths(app, tmp_path)
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    list_resp = client.get(f'/files/list?path={ops_dir}')
    assert list_resp.status_code == 200
    list_payload = list_resp.get_json()
    assert list_payload['success'] is True
    assert any(item['name'] == 'ops.txt' for item in list_payload['data']['items'])

    read_resp = client.get(f'/files/read?path={ops_dir / "ops.txt"}')
    assert read_resp.status_code == 200
    assert read_resp.get_json()['data']['content'] == 'ops-data'

    write_resp = client.post('/files/write', json={'path': str(ops_dir / 'new.txt'), 'content': 'new-content'})
    assert write_resp.status_code == 200
    assert (ops_dir / 'new.txt').read_text(encoding='utf-8') == 'new-content'

    upload_resp = client.post(
        '/files/upload',
        data={'path': str(ops_dir), 'file': (io.BytesIO(b'upload-content'), 'upload.txt')},
        content_type='multipart/form-data',
    )
    assert upload_resp.status_code == 200
    assert (ops_dir / 'upload.txt').read_bytes() == b'upload-content'


def test_viewer_write_denied_with_standard_error_and_audit(client, seed_users, app, tmp_path):
    _, _, viewer_dir = _prepare_acl_paths(app, tmp_path)
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    response = client.post('/files/write', json={'path': str(viewer_dir / 'blocked.txt'), 'content': 'nope'})
    assert response.status_code == 403
    assert response.get_json() == {
        'success': False,
        'error': {
            'code': 'FILE_PERMISSION_DENIED',
            'message': 'No permission to access this path',
        },
    }

    with app.app_context():
        audit = AuditLog.query.filter_by(action='file.write', result='failed').order_by(AuditLog.id.desc()).first()
        assert audit is not None
        assert audit.username == 'viewer'


def test_path_traversal_like_access_denied_and_audited(client, seed_users, app, tmp_path):
    _, ops_dir, viewer_dir = _prepare_acl_paths(app, tmp_path)
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    traversal_path = str(ops_dir / '..' / 'viewer' / 'viewer.txt')
    response = client.get(f'/files/read?path={traversal_path}')
    assert response.status_code == 403
    payload = response.get_json()
    assert payload['success'] is False
    assert payload['error'] == {
        'code': 'FILE_PERMISSION_DENIED',
        'message': 'No permission to access this path',
    }

    with app.app_context():
        audit = AuditLog.query.filter_by(action='file.read', result='failed').order_by(AuditLog.id.desc()).first()
        assert audit is not None
        assert audit.target == str((viewer_dir / 'viewer.txt').resolve())


def test_ops_delete_denied_by_rbac_and_audited(client, seed_users, app, tmp_path):
    _, ops_dir, _ = _prepare_acl_paths(app, tmp_path)
    target = ops_dir / 'ops.txt'
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    response = client.delete(f'/files/delete?path={target}')
    assert response.status_code == 403
    assert target.exists()
    assert response.get_json()['error']['code'] == 'FILE_PERMISSION_DENIED'

    with app.app_context():
        audit = AuditLog.query.filter_by(action='file.delete', result='failed').order_by(AuditLog.id.desc()).first()
        assert audit is not None
        assert audit.username == 'operator'
