from app.blueprints.k8s import routes as k8s_routes
from app.utils.k8s_client import K8sClientError


def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


def test_nodes_route_handles_k8s_error(client, seed_users, monkeypatch):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    monkeypatch.setattr(
        k8s_routes,
        'list_nodes',
        lambda: (_ for _ in ()).throw(K8sClientError('Unable to load Kubernetes configuration.')),
    )

    response = client.get('/k8s/nodes')
    assert response.status_code == 200
    assert b'Unable to load Kubernetes configuration.' in response.data


def test_pods_route_renders_items(client, seed_users, monkeypatch):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])

    monkeypatch.setattr(k8s_routes, 'list_namespaces', lambda: ['default', 'dev'])
    monkeypatch.setattr(
        k8s_routes,
        'list_pods',
        lambda ns: [{'name': 'pod-a', 'status': 'Running', 'image': 'nginx:1.0', 'labels_text': 'app=demo'}],
    )

    response = client.get('/k8s/pods?ns=dev')
    assert response.status_code == 200
    assert b'pod-a' in response.data
    assert b'Running' in response.data
    assert b'<select name="ns"' in response.data
    assert b'<option value="dev" selected>' in response.data


def test_create_pod_calls_client(client, seed_users, monkeypatch):
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])
    captured = {}

    def fake_create(ns, name, image, labels):
        captured.update({'ns': ns, 'name': name, 'image': image, 'labels': labels})

    monkeypatch.setattr(k8s_routes, 'create_pod', fake_create)

    response = client.post(
        '/k8s/pods/create',
        data={
            'ns': 'dev',
            'name': 'pod-new',
            'image': 'nginx:latest',
            'labels': 'app=demo\nteam=ops',
        },
        follow_redirects=False,
    )

    assert response.status_code == 302
    assert captured == {
        'ns': 'dev',
        'name': 'pod-new',
        'image': 'nginx:latest',
        'labels': {'app': 'demo', 'team': 'ops'},
    }


def test_update_configmap_parses_data(client, seed_users, monkeypatch):
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])
    captured = {}

    def fake_update(ns, name, data):
        captured.update({'ns': ns, 'name': name, 'data': data})

    monkeypatch.setattr(k8s_routes, 'update_configmap', fake_update)

    response = client.post(
        '/k8s/configmaps/update',
        data={
            'ns': 'dev',
            'name': 'app-conf',
            'data': 'LOG_LEVEL=debug\nTZ=Asia/Shanghai',
        },
        follow_redirects=False,
    )

    assert response.status_code == 302
    assert captured == {
        'ns': 'dev',
        'name': 'app-conf',
        'data': {'LOG_LEVEL': 'debug', 'TZ': 'Asia/Shanghai'},
    }


def test_update_service_parses_comma_selector(client, seed_users, monkeypatch):
    _login(client, seed_users['admin']['username'], seed_users['admin']['password'])
    captured = {}

    def fake_update(ns, name, selector, port, target_port, service_type):
        captured.update(
            {
                'ns': ns,
                'name': name,
                'selector': selector,
                'port': port,
                'target_port': target_port,
                'service_type': service_type,
            }
        )

    monkeypatch.setattr(k8s_routes, 'update_service', fake_update)

    response = client.post(
        '/k8s/services/update',
        data={
            'ns': 'dev',
            'name': 'svc-web',
            'selector': 'app=web, tier=frontend',
            'port': '80',
            'target_port': 'http',
            'service_type': 'ClusterIP',
        },
        follow_redirects=False,
    )

    assert response.status_code == 302
    assert captured == {
        'ns': 'dev',
        'name': 'svc-web',
        'selector': {'app': 'web', 'tier': 'frontend'},
        'port': 80,
        'target_port': 'http',
        'service_type': 'ClusterIP',
    }
