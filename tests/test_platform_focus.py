def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


def test_removed_modules_return_404_after_login(client, seed_users):
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])

    assert client.get('/docker/containers').status_code == 404
    assert client.get('/docker/images').status_code == 404
    assert client.get('/k8s/nodes').status_code == 404
    assert client.get('/k8s/pods').status_code == 404
    assert client.get('/system/filesystem').status_code == 404
    assert client.get('/system/users').status_code == 404


def test_dashboard_focuses_on_host_operations(client, seed_users):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    response = client.get('/')

    assert response.status_code == 200
    assert '主机运维总览'.encode('utf-8') in response.data
    assert '主机管理'.encode('utf-8') in response.data
    assert '系统监控'.encode('utf-8') in response.data
    assert '自动化任务'.encode('utf-8') in response.data
    assert 'Docker 管理'.encode('utf-8') not in response.data
    assert 'Kubernetes 管理'.encode('utf-8') not in response.data
