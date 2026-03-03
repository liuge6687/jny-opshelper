from datetime import datetime, timezone


class JobExecutionError(RuntimeError):
    pass


def _merge_params(default_params, override_params):
    merged = dict(default_params or {})
    merged.update(override_params or {})
    return merged


def _run_pod_health_scan(params):
    namespace = (params.get('namespace') or 'default').strip() or 'default'
    pods = params.get('pods') or ['api-server', 'worker', 'frontend']
    unhealthy = [pod for pod in pods if 'fail' in str(pod).lower() or 'error' in str(pod).lower()]
    return {
        'namespace': namespace,
        'checked': len(pods),
        'healthy': len(pods) - len(unhealthy),
        'unhealthy': unhealthy,
    }


def _run_log_collection(params):
    namespace = (params.get('namespace') or 'default').strip() or 'default'
    tail = int(params.get('tail', 200))
    targets = params.get('targets') or ['api-server', 'worker']
    return {
        'namespace': namespace,
        'tail': max(1, min(tail, 5000)),
        'targets': targets,
        'files_collected': len(targets),
    }


def _run_configmap_change_preview(params):
    namespace = (params.get('namespace') or 'default').strip() or 'default'
    configmap_name = (params.get('name') or 'app-config').strip() or 'app-config'
    data = params.get('data') or {}
    return {
        'namespace': namespace,
        'name': configmap_name,
        'changed_keys': sorted(list(data.keys())),
        'changed_count': len(data),
        'preview_only': True,
    }


_HANDLERS = {
    'pod_health_scan': _run_pod_health_scan,
    'log_collection': _run_log_collection,
    'configmap_change_preview': _run_configmap_change_preview,
}


def execute_job(handler, default_params, runtime_params):
    fn = _HANDLERS.get(handler)
    if fn is None:
        raise JobExecutionError(f'Unknown job handler: {handler}')

    merged = _merge_params(default_params, runtime_params)
    started = datetime.now(timezone.utc)
    payload = fn(merged)
    finished = datetime.now(timezone.utc)
    duration_ms = int((finished - started).total_seconds() * 1000)
    return merged, payload, duration_ms
