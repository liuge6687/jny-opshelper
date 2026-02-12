from functools import lru_cache
from flask import current_app, has_app_context
from kubernetes import client, config
from kubernetes.client.exceptions import ApiException


class K8sClientError(RuntimeError):
    pass


def _normalize_api_server(host: str) -> str:
    host = (host or '').strip()
    if not host:
        return host
    if '://' in host:
        return host
    if ':' in host:
        return f'https://{host}'
    return f'https://{host}:6443'


def _load_explicit_config() -> bool:
    if not has_app_context():
        return False

    host = _normalize_api_server(current_app.config.get('K8S_API_SERVER'))
    if not host:
        return False

    cfg = client.Configuration()
    cfg.host = host
    cfg.verify_ssl = bool(current_app.config.get('K8S_VERIFY_SSL', True))

    token = current_app.config.get('K8S_TOKEN')
    if token:
        cfg.api_key = {'authorization': token}
        cfg.api_key_prefix = {'authorization': 'Bearer'}

    ca_cert = current_app.config.get('K8S_CA_CERT')
    if ca_cert:
        cfg.ssl_ca_cert = ca_cert

    client.Configuration.set_default(cfg)
    return True


@lru_cache(maxsize=1)
def _load_config():
    if _load_explicit_config():
        return
    try:
        config.load_kube_config()
    except Exception:
        try:
            config.load_incluster_config()
        except Exception as exc:
            raise K8sClientError('Unable to load Kubernetes configuration.') from exc


def _safe_call(action):
    _load_config()
    try:
        return action()
    except ApiException as exc:
        reason = exc.reason or 'Unknown'
        detail = ''
        if getattr(exc, 'body', None):
            body_text = str(exc.body).strip()
            if body_text:
                detail = f' | details: {body_text[:400]}'
        raise K8sClientError(f'Kubernetes API error: {exc.status} {reason}{detail}') from exc
    except K8sClientError:
        raise
    except Exception as exc:
        raise K8sClientError(f'Failed to access Kubernetes API: {exc}') from exc


def _labels_to_text(labels):
    labels = labels or {}
    return ', '.join(f'{k}={v}' for k, v in labels.items())


def _data_to_text(data):
    data = data or {}
    return '\n'.join(f'{k}={v}' for k, v in data.items())


def _ports_to_text(ports):
    items = []
    for port in ports or []:
        target = port.target_port if port.target_port is not None else '-'
        items.append(f'{port.port}->{target}')
    return ', '.join(items)


def list_nodes():
    def _fetch():
        v1 = client.CoreV1Api()
        nodes = v1.list_node().items
        return [{'name': n.metadata.name, 'status': _node_status(n)} for n in nodes]

    return _safe_call(_fetch)


def list_namespaces():
    def _fetch():
        v1 = client.CoreV1Api()
        items = v1.list_namespace().items
        names = [ns.metadata.name for ns in items if ns.metadata and ns.metadata.name]
        return sorted(set(names))

    return _safe_call(_fetch)


def list_pods(namespace='default'):
    def _fetch():
        v1 = client.CoreV1Api()
        pods = v1.list_namespaced_pod(namespace).items
        result = []
        for pod in pods:
            image = ''
            if pod.spec and pod.spec.containers:
                image = pod.spec.containers[0].image or ''
            result.append(
                {
                    'name': pod.metadata.name,
                    'status': pod.status.phase,
                    'image': image,
                    'labels_text': _labels_to_text(pod.metadata.labels),
                }
            )
        return result

    return _safe_call(_fetch)


def create_pod(namespace, name, image, labels=None):
    labels = labels or {}

    def _action():
        v1 = client.CoreV1Api()
        body = client.V1Pod(
            metadata=client.V1ObjectMeta(name=name, labels=labels),
            spec=client.V1PodSpec(
                containers=[client.V1Container(name='main', image=image)],
                restart_policy='Always',
            ),
        )
        v1.create_namespaced_pod(namespace=namespace, body=body)

    _safe_call(_action)


def update_pod_image(namespace, name, image):
    def _action():
        v1 = client.CoreV1Api()
        pod = v1.read_namespaced_pod(name=name, namespace=namespace)
        if not pod.spec or not pod.spec.containers:
            raise K8sClientError('Pod has no updatable container.')

        container_name = pod.spec.containers[0].name
        patch = {'spec': {'containers': [{'name': container_name, 'image': image}]}}
        v1.patch_namespaced_pod(name=name, namespace=namespace, body=patch)

    _safe_call(_action)


def delete_pod(namespace, name):
    def _action():
        v1 = client.CoreV1Api()
        v1.delete_namespaced_pod(name=name, namespace=namespace)

    _safe_call(_action)


def list_services(namespace='default'):
    def _fetch():
        v1 = client.CoreV1Api()
        svcs = v1.list_namespaced_service(namespace).items
        result = []
        for svc in svcs:
            first_port = svc.spec.ports[0] if svc.spec.ports else None
            result.append(
                {
                    'name': svc.metadata.name,
                    'type': svc.spec.type,
                    'selector_text': _labels_to_text(svc.spec.selector),
                    'ports_text': _ports_to_text(svc.spec.ports),
                    'port': first_port.port if first_port else 80,
                    'target_port': first_port.target_port if first_port and first_port.target_port is not None else 80,
                }
            )
        return result

    return _safe_call(_fetch)


def create_service(namespace, name, selector, port, target_port, service_type='ClusterIP'):
    def _action():
        v1 = client.CoreV1Api()
        body = client.V1Service(
            metadata=client.V1ObjectMeta(name=name),
            spec=client.V1ServiceSpec(
                selector=selector,
                ports=[
                    client.V1ServicePort(
                        port=int(port),
                        target_port=target_port,
                        protocol='TCP',
                    )
                ],
                type=service_type,
            ),
        )
        v1.create_namespaced_service(namespace=namespace, body=body)

    _safe_call(_action)


def update_service(namespace, name, selector, port, target_port, service_type='ClusterIP'):
    def _action():
        v1 = client.CoreV1Api()
        patch = {
            'spec': {
                'selector': selector,
                'ports': [
                    {
                        'port': int(port),
                        'targetPort': target_port,
                        'protocol': 'TCP',
                    }
                ],
                'type': service_type,
            }
        }
        v1.patch_namespaced_service(name=name, namespace=namespace, body=patch)

    _safe_call(_action)


def delete_service(namespace, name):
    def _action():
        v1 = client.CoreV1Api()
        v1.delete_namespaced_service(name=name, namespace=namespace)

    _safe_call(_action)


def list_configmaps(namespace='default'):
    def _fetch():
        v1 = client.CoreV1Api()
        cms = v1.list_namespaced_config_map(namespace).items
        return [
            {
                'name': cm.metadata.name,
                'data_keys': list((cm.data or {}).keys()),
                'data_text': _data_to_text(cm.data),
            }
            for cm in cms
        ]

    return _safe_call(_fetch)


def create_configmap(namespace, name, data):
    def _action():
        v1 = client.CoreV1Api()
        body = client.V1ConfigMap(metadata=client.V1ObjectMeta(name=name), data=data)
        v1.create_namespaced_config_map(namespace=namespace, body=body)

    _safe_call(_action)


def update_configmap(namespace, name, data):
    def _action():
        v1 = client.CoreV1Api()
        patch = {'data': data}
        v1.patch_namespaced_config_map(name=name, namespace=namespace, body=patch)

    _safe_call(_action)


def delete_configmap(namespace, name):
    def _action():
        v1 = client.CoreV1Api()
        v1.delete_namespaced_config_map(name=name, namespace=namespace)

    _safe_call(_action)


def list_ingresses(namespace='default'):
    def _fetch():
        api = client.NetworkingV1Api()
        ings = api.list_namespaced_ingress(namespace).items
        return [{'name': i.metadata.name, 'rules': _ingress_rules(i)} for i in ings]

    return _safe_call(_fetch)


def _node_status(node):
    for condition in node.status.conditions:
        if condition.type == 'Ready':
            return condition.status
    return 'Unknown'


def _ingress_rules(ing):
    rules = []
    if ing.spec and ing.spec.rules:
        for rule in ing.spec.rules:
            rules.append(rule.host or '')
    return rules
