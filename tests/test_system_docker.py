from app.blueprints.system import routes as system_routes
from app.blueprints.docker import routes as docker_routes


def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


def test_system_filesystem_page(client, seed_users, monkeypatch):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    response = client.get('/system/filesystem')
    assert response.status_code == 200
    assert b'id="directoryHealthTable"' in response.data
    assert b'/system/filesystem/health' in response.data


def test_system_filesystem_health_api(client, seed_users, monkeypatch):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])
    monkeypatch.setattr(
        system_routes,
        'get_directory_health_snapshot',
        lambda: {
            'generated_at': '2026-02-24T10:00:00+00:00',
            'directories': [
                {
                    'configured_path': '/var/log',
                    'path': '/var/log',
                    'valid': True,
                    'exists': True,
                    'total_size_bytes': 123,
                    'file_count': 3,
                    'last_modified': '2026-02-24T09:59:00+00:00',
                    'scan_errors': 0,
                    'error': None,
                }
            ],
        },
    )

    response = client.get('/system/filesystem/health')
    assert response.status_code == 200
    payload = response.get_json()
    assert payload['generated_at'] == '2026-02-24T10:00:00+00:00'
    assert payload['directories'][0]['path'] == '/var/log'
    assert payload['directories'][0]['exists'] is True
    assert payload['directories'][0]['file_count'] == 3


def test_system_users_page(client, seed_users, monkeypatch):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])
    monkeypatch.setattr(
        system_routes,
        'list_system_users',
        lambda: [{'username': 'ops', 'uid': 1000, 'gid': 1000, 'home': '/home/ops', 'shell': '/bin/bash'}],
    )

    response = client.get('/system/users')
    assert response.status_code == 200
    assert b'ops' in response.data
    assert b'/home/ops' in response.data


def test_docker_containers_page(client, seed_users, monkeypatch):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])
    monkeypatch.setattr(
        docker_routes,
        'list_containers',
        lambda: [{'id': 'abc123', 'name': 'web', 'image': 'nginx:latest', 'status': 'Up', 'ports': '80/tcp'}],
    )

    response = client.get('/docker/containers')
    assert response.status_code == 200
    assert b'abc123' in response.data
    assert b'nginx:latest' in response.data


def test_docker_images_page(client, seed_users, monkeypatch):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])
    monkeypatch.setattr(
        docker_routes,
        'list_images',
        lambda: [{'repository': 'nginx', 'tag': 'latest', 'id': 'sha256:1', 'size': '188MB', 'created': '2 days ago'}],
    )

    response = client.get('/docker/images')
    assert response.status_code == 200
    assert b'nginx' in response.data
    assert b'188MB' in response.data
