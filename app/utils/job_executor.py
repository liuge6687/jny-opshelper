import re
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from flask import current_app, has_app_context

from ..extensions import db
from ..models import Host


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


def _load_managed_hosts():
    return Host.query.filter_by(is_active=True).order_by(Host.environment.asc(), Host.name.asc()).all()


def _resolve_host_targets(handler, params):
    server_targets = list(params.get('server_targets') or [])
    if handler != 'host_connectivity_scan':
        return server_targets

    if not server_targets or server_targets == [DEFAULT_SERVER_TARGET]:
        managed_hosts = _load_managed_hosts()
        if not managed_hosts:
            raise JobExecutionError('No active managed hosts available for host connectivity scan.')
        server_targets = [item.name for item in managed_hosts]

    if len(server_targets) > MAX_SERVER_TARGETS:
        raise JobExecutionError(f'host_connectivity_scan supports at most {MAX_SERVER_TARGETS} managed hosts per run')
    return server_targets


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


def _resolve_host_specs(server_targets):
    hosts = _load_managed_hosts()
    by_name = {item.name: item for item in hosts}
    by_hostname = {}
    for item in hosts:
        by_hostname.setdefault(item.hostname, item)

    specs = []
    missing = []
    for target in server_targets:
        host = by_name.get(target) or by_hostname.get(target)
        if host is None:
            missing.append(
                {
                    'server': target,
                    'reachable': False,
                    'status': 'missing',
                    'error': 'managed host not found',
                }
            )
            continue
        specs.append(
            {
                'id': host.id,
                'name': host.name,
                'hostname': host.hostname,
                'port': int(host.port),
            }
        )
    return specs, missing


def _probe_host_connectivity(host_spec, timeout_seconds):
    started = datetime.now(timezone.utc)
    try:
        with socket.create_connection((host_spec['hostname'], int(host_spec['port'])), timeout=timeout_seconds):
            finished = datetime.now(timezone.utc)
            return {
                'server': host_spec['name'],
                'host_id': host_spec['id'],
                'hostname': host_spec['hostname'],
                'port': host_spec['port'],
                'reachable': True,
                'status': 'online',
                'checked_at': finished.isoformat(),
                'latency_ms': int((finished - started).total_seconds() * 1000),
                'timeout_seconds': timeout_seconds,
            }
    except OSError as exc:
        failed_at = datetime.now(timezone.utc)
        return {
            'server': host_spec['name'],
            'host_id': host_spec['id'],
            'hostname': host_spec['hostname'],
            'port': host_spec['port'],
            'reachable': False,
            'status': 'offline',
            'checked_at': failed_at.isoformat(),
            'timeout_seconds': timeout_seconds,
            'error': str(exc),
        }


def _host_scan_worker_count(total_targets):
    default_workers = min(20, MAX_SERVER_TARGETS)
    configured = default_workers
    if has_app_context():
        configured = int(current_app.config.get('HOST_CONNECTIVITY_SCAN_MAX_WORKERS', default_workers) or default_workers)
    return max(1, min(configured, MAX_SERVER_TARGETS, max(1, total_targets)))


def _execute_host_connectivity_scan(default_params, runtime_params):
    merged = normalize_job_params(default_params, runtime_params)
    server_targets = _resolve_host_targets('host_connectivity_scan', merged)
    merged['server_targets'] = server_targets
    merged['server'] = server_targets[0]

    timeout_seconds = float(merged.get('timeout_seconds', 1.5) or 1.5)
    host_specs, missing_results = _resolve_host_specs(server_targets)
    if not host_specs and missing_results:
        payload = _aggregate_host_connectivity_scan(merged, missing_results)
        return merged, payload, 0

    started = datetime.now(timezone.utc)
    worker_count = _host_scan_worker_count(len(host_specs))
    with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix='host-scan') as executor:
        results = list(executor.map(lambda item: _probe_host_connectivity(item, timeout_seconds), host_specs))

    results.extend(missing_results)
    result_by_host_id = {item.get('host_id'): item for item in results if item.get('host_id')}
    if result_by_host_id:
        for host in Host.query.filter(Host.id.in_(list(result_by_host_id.keys()))).all():
            item = result_by_host_id.get(host.id)
            if item:
                host.status = item.get('status') or host.status
                checked_at = item.get('checked_at')
                if checked_at:
                    host.last_check_at = datetime.fromisoformat(checked_at)
                host.last_latency_ms = item.get('latency_ms')
                host.last_error = item.get('error')
        db.session.commit()

    ordered_results = []
    by_server = {}
    for item in results:
        by_server.setdefault(item.get('server'), item)
    for target in server_targets:
        ordered_results.append(
            by_server.get(
                target,
                {
                    'server': target,
                    'reachable': False,
                    'status': 'missing',
                    'error': 'managed host not found',
                },
            )
        )

    payload = _aggregate_host_connectivity_scan(merged, ordered_results)
    payload['worker_count'] = worker_count
    finished = datetime.now(timezone.utc)
    duration_ms = int((finished - started).total_seconds() * 1000)
    return merged, payload, duration_ms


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


def _aggregate_host_connectivity_scan(params, results):
    reachable = [item for item in results if item.get('reachable')]
    unreachable = [item for item in results if not item.get('reachable')]
    return {
        'server_targets': list(params.get('server_targets') or []),
        'server_count': len(results),
        'reachable_count': len(reachable),
        'unreachable_count': len(unreachable),
        'reachable_servers': [item.get('server') for item in reachable],
        'unreachable_servers': [
            {
                'server': item.get('server'),
                'error': item.get('error'),
                'status': item.get('status'),
            }
            for item in unreachable
        ],
        'server_results': results,
    }


_AGGREGATORS = {
    'pod_health_scan': _aggregate_pod_health_scan,
    'log_collection': _aggregate_log_collection,
    'configmap_change_preview': _aggregate_configmap_change_preview,
}


def execute_job(handler, default_params, runtime_params):
    if handler == 'host_connectivity_scan':
        return _execute_host_connectivity_scan(default_params, runtime_params)

    fn = _HANDLERS.get(handler)
    if fn is None:
        raise JobExecutionError(f'Unknown job handler: {handler}')

    merged = normalize_job_params(default_params, runtime_params)
    server_targets = _resolve_host_targets(handler, merged)
    merged['server_targets'] = server_targets
    merged['server'] = server_targets[0]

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
