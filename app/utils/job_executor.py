import re
from datetime import datetime, timezone


class JobExecutionError(RuntimeError):
    pass


class JobParameterError(ValueError):
    pass


DEFAULT_SERVER_TARGET = 'local'
MAX_SERVER_TARGETS = 50


def _merge_params(default_params, override_params):
    merged = dict(default_params or {})
    merged.update(override_params or {})
    return merged


def _split_server_values(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in re.split(r'[\r\n,]+', value) if item.strip()]
    if isinstance(value, (list, tuple, set)):
        items = []
        for entry in value:
            items.extend(_split_server_values(entry))
        return items
    raise JobParameterError('server_targets must be a string or an array of strings')


def _dedupe_keep_order(items):
    seen = set()
    cleaned = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        cleaned.append(item)
    return cleaned


def normalize_job_params(default_params, runtime_params):
    merged = _merge_params(default_params, runtime_params)

    raw_targets = []
    for key in ('server_targets', 'servers', 'hosts'):
        raw_targets.extend(_split_server_values(merged.get(key)))
    for key in ('server', 'server_target', 'host'):
        raw_targets.extend(_split_server_values(merged.get(key)))

    server_targets = _dedupe_keep_order(raw_targets)
    if not server_targets:
        server_targets = [DEFAULT_SERVER_TARGET]
    if len(server_targets) > MAX_SERVER_TARGETS:
        raise JobParameterError(f'server_targets supports at most {MAX_SERVER_TARGETS} items')

    for key in ('servers', 'hosts', 'server_target', 'host'):
        merged.pop(key, None)

    merged['server_targets'] = server_targets
    merged['server'] = server_targets[0]
    return merged


def _get_server(params):
    return (params.get('server') or DEFAULT_SERVER_TARGET).strip() or DEFAULT_SERVER_TARGET


def _run_pod_health_scan(params):
    server = _get_server(params)
    namespace = (params.get('namespace') or 'default').strip() or 'default'
    pods = params.get('pods') or ['api-server', 'worker', 'frontend']
    unhealthy = [pod for pod in pods if 'fail' in str(pod).lower() or 'error' in str(pod).lower()]
    return {
        'server': server,
        'namespace': namespace,
        'checked': len(pods),
        'healthy': len(pods) - len(unhealthy),
        'unhealthy': unhealthy,
    }


def _run_log_collection(params):
    server = _get_server(params)
    namespace = (params.get('namespace') or 'default').strip() or 'default'
    tail = int(params.get('tail', 200))
    targets = params.get('targets') or ['api-server', 'worker']
    return {
        'server': server,
        'namespace': namespace,
        'tail': max(1, min(tail, 5000)),
        'targets': targets,
        'files_collected': len(targets),
    }


def _run_configmap_change_preview(params):
    server = _get_server(params)
    namespace = (params.get('namespace') or 'default').strip() or 'default'
    configmap_name = (params.get('name') or 'app-config').strip() or 'app-config'
    data = params.get('data') or {}
    return {
        'server': server,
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


def _aggregate_pod_health_scan(params, results):
    unhealthy = []
    checked = 0
    healthy = 0
    for result in results:
        checked += int(result.get('checked') or 0)
        healthy += int(result.get('healthy') or 0)
        unhealthy.extend(
            {'server': result.get('server'), 'pod': pod}
            for pod in (result.get('unhealthy') or [])
        )

    return {
        'namespace': params.get('namespace'),
        'server_targets': list(params.get('server_targets') or []),
        'server_count': len(results),
        'checked': checked,
        'healthy': healthy,
        'unhealthy': unhealthy,
        'server_results': results,
    }


def _aggregate_log_collection(params, results):
    return {
        'namespace': params.get('namespace'),
        'tail': max(1, min(int(params.get('tail', 200)), 5000)),
        'targets': params.get('targets') or ['api-server', 'worker'],
        'server_targets': list(params.get('server_targets') or []),
        'server_count': len(results),
        'files_collected': sum(int(item.get('files_collected') or 0) for item in results),
        'server_results': results,
    }


def _aggregate_configmap_change_preview(params, results):
    first = results[0] if results else {}
    return {
        'namespace': params.get('namespace'),
        'name': first.get('name') or (params.get('name') or 'app-config'),
        'changed_keys': first.get('changed_keys') or [],
        'changed_count': int(first.get('changed_count') or 0),
        'preview_only': True,
        'server_targets': list(params.get('server_targets') or []),
        'server_count': len(results),
        'server_results': results,
    }


_AGGREGATORS = {
    'pod_health_scan': _aggregate_pod_health_scan,
    'log_collection': _aggregate_log_collection,
    'configmap_change_preview': _aggregate_configmap_change_preview,
}


def execute_job(handler, default_params, runtime_params):
    fn = _HANDLERS.get(handler)
    if fn is None:
        raise JobExecutionError(f'Unknown job handler: {handler}')

    merged = normalize_job_params(default_params, runtime_params)
    server_targets = list(merged.get('server_targets') or [])
    started = datetime.now(timezone.utc)
    if len(server_targets) == 1:
        payload = fn(merged)
        payload['server_targets'] = server_targets
        payload['server_count'] = 1
    else:
        results = []
        for server in server_targets:
            target_params = dict(merged)
            target_params['server'] = server
            results.append(fn(target_params))

        aggregator = _AGGREGATORS.get(handler)
        if aggregator is None:
            payload = {
                'server_targets': server_targets,
                'server_count': len(results),
                'server_results': results,
            }
        else:
            payload = aggregator(merged, results)
    finished = datetime.now(timezone.utc)
    duration_ms = int((finished - started).total_seconds() * 1000)
    return merged, payload, duration_ms
