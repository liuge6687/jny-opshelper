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
    monkeypatch.setattr(
        system_routes,
        'get_filesystem_layout',
        lambda: [{'path': '/', 'purpose': 'root', 'examples': 'etc,var,home'}],
    )

    response = client.get('/system/filesystem')
    assert response.status_code == 200
    assert b'<h3>\xe6\x96\x87\xe4\xbb\xb6\xe7\xb3\xbb\xe7\xbb\x9f\xe7\xbb\x84\xe6\x88\x90</h3>' in response.data
    assert b'etc,var,home' in response.data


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
