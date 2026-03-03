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
    root = (tmp_path / 'files-api').resolve()
    ops_dir = root / 'ops'
    viewer_dir = root / 'viewer'
    ops_dir.mkdir(parents=True, exist_ok=True)
    viewer_dir.mkdir(parents=True, exist_ok=True)
    (ops_dir / 'ops.txt').write_text('ops-data', encoding='utf-8')
    (viewer_dir / 'viewer.txt').write_text('viewer-data', encoding='utf-8')

    app.config['FILE_BROWSER_ROOT'] = str(root)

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


def test_viewer_can_list_read_download_and_preview(client, seed_users, app, tmp_path):
    root, ops_dir, _ = _prepare_acl_paths(app, tmp_path)
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    list_resp = client.get(f'/files/list?path={root}')
    assert list_resp.status_code == 200
    list_payload = list_resp.get_json()
    assert list_payload['success'] is True
    assert {item['name'] for item in list_payload['data']['items']} == {'ops', 'viewer'}

    read_resp = client.get(f'/files/read?path={ops_dir / "ops.txt"}')
    assert read_resp.status_code == 200
    assert read_resp.get_json()['data']['content'] == 'ops-data'

    download_resp = client.get(f'/files/download?path={ops_dir / "ops.txt"}')
    assert download_resp.status_code == 200
    assert download_resp.data == b'ops-data'
    assert 'attachment;' in (download_resp.headers.get('Content-Disposition') or '').lower()

    preview_resp = client.get(f'/files/preview?path={ops_dir / "ops.txt"}')
    assert preview_resp.status_code == 200
    assert preview_resp.data.decode('utf-8') == 'ops-data'
    assert 'text/plain' in (preview_resp.headers.get('Content-Type') or '').lower()

    with app.app_context():
        download_audit = (
            AuditLog.query.filter_by(action='file.download', result='success').order_by(AuditLog.id.desc()).first()
        )
        preview_audit = (
            AuditLog.query.filter_by(action='file.preview', result='success').order_by(AuditLog.id.desc()).first()
        )
        assert download_audit is not None
        assert preview_audit is not None
        assert download_audit.username == 'viewer'


def test_viewer_write_and_delete_denied_with_standard_error_and_audit(client, seed_users, app, tmp_path):
    _, ops_dir, viewer_dir = _prepare_acl_paths(app, tmp_path)
    target = ops_dir / 'ops.txt'
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    write_resp = client.post('/files/write', json={'path': str(viewer_dir / 'blocked.txt'), 'content': 'nope'})
    assert write_resp.status_code == 403
    assert write_resp.get_json() == {
        'success': False,
        'error': {
            'code': 'FILE_PERMISSION_DENIED',
            'message': 'No permission',
            'detail': '',
        },
    }

    delete_resp = client.delete(f'/files/delete?path={target}')
    assert delete_resp.status_code == 403
    assert delete_resp.get_json() == {
        'success': False,
        'error': {
            'code': 'FILE_PERMISSION_DENIED',
            'message': 'No permission',
            'detail': '',
        },
    }
    assert target.exists()

    with app.app_context():
        denied_write = AuditLog.query.filter_by(action='file.write', result='failed').order_by(AuditLog.id.desc()).first()
        denied_delete = (
            AuditLog.query.filter_by(action='file.delete', result='failed').order_by(AuditLog.id.desc()).first()
        )
        assert denied_write is not None
        assert denied_delete is not None
        assert denied_write.username == 'viewer'


def test_admin_has_full_file_permissions(client, seed_users, app, tmp_path):
    _, ops_dir, _ = _prepare_acl_paths(app, tmp_path)
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])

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

    download_resp = client.get(f'/files/download?path={ops_dir / "upload.txt"}')
    assert download_resp.status_code == 200
    assert download_resp.data == b'upload-content'

    delete_resp = client.delete(f'/files/delete?path={ops_dir / "new.txt"}')
    assert delete_resp.status_code == 200
    assert not (ops_dir / 'new.txt').exists()


def test_non_authenticated_user_gets_401(client, app, tmp_path):
    root, _, _ = _prepare_acl_paths(app, tmp_path)
    response = client.get(f'/files/list?path={root}')
    assert response.status_code == 401
    assert response.get_json() == {
        'success': False,
        'error': {
            'code': 'AUTH_UNAUTHORIZED',
            'message': 'Authentication required.',
            'detail': '',
        },
    }


def test_access_outside_sandbox_denied_and_audited(client, seed_users, app, tmp_path):
    root, _, _ = _prepare_acl_paths(app, tmp_path)
    outside_file = (tmp_path / 'outside.txt').resolve()
    outside_file.write_text('outside', encoding='utf-8')
    assert outside_file.parent != root

    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])
    response = client.get(f'/files/read?path={outside_file}')
    assert response.status_code == 403
    assert response.get_json() == {
        'success': False,
        'error': {
            'code': 'FILE_PERMISSION_DENIED',
            'message': 'No permission',
            'detail': '',
        },
    }

    with app.app_context():
        audit = AuditLog.query.filter_by(action='file.read', result='failed').order_by(AuditLog.id.desc()).first()
        assert audit is not None
        assert audit.target == str(outside_file)


def test_upload_file_too_large(client, seed_users, app, tmp_path):
    _, ops_dir, _ = _prepare_acl_paths(app, tmp_path)
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    too_large = io.BytesIO(b'x' * (10 * 1024 * 1024 + 1))
    response = client.post(
        '/files/upload',
        data={'path': str(ops_dir), 'file': (too_large, 'big.bin')},
        content_type='multipart/form-data',
    )
    assert response.status_code == 413
    payload = response.get_json()
    assert payload['success'] is False
    assert payload['error']['code'] == 'FILE_TOO_LARGE'
