def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


def test_terminal_requires_operator_or_admin(client, seed_users):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])
    response = client.get('/terminal/')
    assert response.status_code == 403
    assert b'403' in response.data


def test_terminal_allows_admin(client, seed_users):
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])
    response = client.get('/terminal/')
    assert response.status_code == 200
    assert b'id="cmd"' in response.data


def test_audit_requires_admin(client, seed_users):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])
    response = client.get('/audit/')
    assert response.status_code == 403


def test_audit_allows_admin(client, seed_users):
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])
    response = client.get('/audit/')
    assert response.status_code == 200
    assert b'<table' in response.data
