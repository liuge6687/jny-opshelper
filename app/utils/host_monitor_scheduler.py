import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from types import SimpleNamespace

from flask import current_app

from ..extensions import db
from ..models import Host, SystemConfig
from . import ssh_client
from .monitor_service import cleanup_old_data_if_needed, record_host_snapshot

HOST_POLLER_ENABLED_KEY = 'host_metrics_poller_enabled'
HOST_POLLER_INTERVAL_KEY = 'host_metrics_poller_interval_seconds'
HOST_POLLER_LAST_RUN_AT_KEY = 'host_metrics_poller_last_run_at'
HOST_POLLER_LAST_SUMMARY_KEY = 'host_metrics_poller_last_summary'

HOST_POLLER_INTERVAL_OPTIONS = [180, 300, 600, 900, 1800]

_scheduler_lock = threading.Lock()
_cycle_lock = threading.Lock()
_scheduler_thread = None
_scheduler_stop_event = threading.Event()
_manual_trigger_thread = None


def get_host_poller_interval_options():
    return list(HOST_POLLER_INTERVAL_OPTIONS)


def get_host_poller_settings(app=None):
    app = app or current_app
    fallback_enabled = bool(app.config.get('HOST_METRICS_POLLER_ENABLED', True))
    fallback_interval = int(app.config.get('HOST_METRICS_POLLER_INTERVAL_SECONDS', 300) or 300)

    enabled = _get_config_bool(HOST_POLLER_ENABLED_KEY, fallback_enabled)
    interval_seconds = _get_config_int(HOST_POLLER_INTERVAL_KEY, fallback_interval)
    interval_seconds = _normalize_interval(interval_seconds)
    last_run_at = _get_config_str(HOST_POLLER_LAST_RUN_AT_KEY)
    last_summary = _get_config_json(HOST_POLLER_LAST_SUMMARY_KEY, {})

    return {
        'enabled': enabled,
        'interval_seconds': interval_seconds,
        'last_run_at': last_run_at,
        'last_summary': last_summary,
    }


def save_host_poller_settings(enabled: bool, interval_seconds: int):
    interval_seconds = _normalize_interval(interval_seconds)
    _set_system_config(HOST_POLLER_ENABLED_KEY, '1' if enabled else '0', 'bool', 'Enable host metrics poller')
    _set_system_config(
        HOST_POLLER_INTERVAL_KEY,
        str(interval_seconds),
        'int',
        'Host metrics poller interval in seconds',
    )
    db.session.commit()
    return get_host_poller_settings()


def run_host_monitor_cycle(app=None):
    app = app or current_app._get_current_object()
    with _cycle_lock:
        with app.app_context():
            started_at = datetime.now(timezone.utc)
            hosts = Host.query.filter_by(is_active=True).order_by(Host.environment.asc(), Host.name.asc()).all()
            host_specs = [_build_host_spec(host) for host in hosts]
            timeout = int(app.config.get('HOST_METRICS_POLLER_SSH_TIMEOUT', 5) or 5)
            max_workers = max(1, min(int(app.config.get('HOST_METRICS_POLLER_MAX_WORKERS', 10) or 10), max(1, len(host_specs))))
            summary = {
                'started_at': started_at.isoformat(),
                'total_hosts': len(hosts),
                'success_hosts': 0,
                'failed_hosts': 0,
                'results': [],
            }

            payload_by_host_id = _collect_host_metrics_parallel(host_specs, timeout=timeout, max_workers=max_workers)

            for host in hosts:
                payload = payload_by_host_id.get(host.id) or {
                    'ok': False,
                    'error': 'host payload missing',
                    'checked_at': datetime.now(timezone.utc).isoformat(),
                }
                record_host_snapshot(host, payload, run_cleanup=False)
                if payload.get('ok'):
                    summary['success_hosts'] += 1
                else:
                    summary['failed_hosts'] += 1
                summary['results'].append(
                    {
                        'host': host.name,
                        'ok': bool(payload.get('ok')),
                        'error': payload.get('error') or '',
                        'checked_at': payload.get('checked_at'),
                    }
                )

            cleanup_old_data_if_needed()

            finished_at = datetime.now(timezone.utc)
            summary['finished_at'] = finished_at.isoformat()
            summary['duration_ms'] = int((finished_at - started_at).total_seconds() * 1000)
            summary['max_workers'] = max_workers
            summary['ssh_timeout_seconds'] = timeout

            _set_system_config(
                HOST_POLLER_LAST_RUN_AT_KEY,
                finished_at.isoformat(),
                'string',
                'Last host metrics poller completion time',
            )
            _set_system_config(
                HOST_POLLER_LAST_SUMMARY_KEY,
                json.dumps(summary, ensure_ascii=False),
                'json',
                'Last host metrics poller summary',
            )
            db.session.commit()
            db.session.remove()
            return summary


def trigger_host_monitor_cycle_async(app=None):
    app = app or current_app._get_current_object()
    global _manual_trigger_thread
    with _scheduler_lock:
        if _manual_trigger_thread and _manual_trigger_thread.is_alive():
            return False
        _manual_trigger_thread = threading.Thread(
            target=_run_manual_cycle_thread,
            args=(app,),
            name='host-metrics-poller-manual',
            daemon=True,
        )
        _manual_trigger_thread.start()
        return True


def start_host_monitor_scheduler(app):
    if app.config.get('TESTING'):
        return
    if not app.config.get('HOST_METRICS_POLLER_SCHEDULER_ENABLED', True):
        return
    if app.debug and os.environ.get('WERKZEUG_RUN_MAIN') not in {'true', '1'}:
        return

    global _scheduler_thread
    with _scheduler_lock:
        if _scheduler_thread and _scheduler_thread.is_alive():
            return
        _scheduler_stop_event.clear()
        _scheduler_thread = threading.Thread(
            target=_scheduler_loop,
            args=(app,),
            name='host-metrics-poller',
            daemon=True,
        )
        _scheduler_thread.start()


def stop_host_monitor_scheduler():
    _scheduler_stop_event.set()


def _scheduler_loop(app):
    idle_wait_seconds = max(3, int(app.config.get('HOST_METRICS_POLLER_IDLE_CHECK_SECONDS', 5) or 5))
    while not _scheduler_stop_event.is_set():
        try:
            with app.app_context():
                settings = get_host_poller_settings(app)
            if not settings['enabled']:
                _scheduler_stop_event.wait(idle_wait_seconds)
                continue

            run_host_monitor_cycle(app)
            wait_seconds = settings['interval_seconds']
        except Exception:
            app.logger.exception('Host metrics poller cycle failed')
            wait_seconds = idle_wait_seconds

        if _scheduler_stop_event.wait(wait_seconds):
            return


def _run_manual_cycle_thread(app):
    try:
        run_host_monitor_cycle(app)
    except Exception:
        app.logger.exception('Manual host metrics poller cycle failed')


def _normalize_interval(value):
    try:
        value = int(value)
    except (TypeError, ValueError):
        value = 300
    if value not in HOST_POLLER_INTERVAL_OPTIONS:
        value = 300
    return value


def _get_config_row(key):
    return SystemConfig.query.filter_by(key=key).first()


def _get_config_str(key, default=''):
    row = _get_config_row(key)
    if row is None or row.value is None:
        return default
    return str(row.value)


def _get_config_bool(key, default=False):
    raw = _get_config_str(key, None)
    if raw is None:
        return default
    return str(raw).strip().lower() in {'1', 'true', 'yes', 'on'}


def _get_config_int(key, default=0):
    raw = _get_config_str(key, None)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _get_config_json(key, default=None):
    raw = _get_config_str(key, None)
    if raw is None:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _set_system_config(key, value, value_type='string', description=''):
    row = _get_config_row(key)
    if row is None:
        row = SystemConfig(key=key)
        db.session.add(row)
    row.value = value
    row.value_type = value_type
    row.description = description
    db.session.add(row)


def _build_host_spec(host):
    return {
        'id': host.id,
        'name': host.name,
        'client': SimpleNamespace(
            hostname=host.hostname,
            port=host.port,
            username=host.username,
            auth_type=host.auth_type,
            ssh_password=host.ssh_password,
            ssh_private_key=host.ssh_private_key,
            ssh_passphrase=host.ssh_passphrase,
        ),
    }


def _collect_host_metrics_parallel(host_specs, timeout: int, max_workers: int):
    if not host_specs:
        return {}

    results = {}
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix='host-metrics') as executor:
        future_map = {
            executor.submit(ssh_client.get_linux_host_metrics, spec['client'], timeout): spec
            for spec in host_specs
        }
        for future in as_completed(future_map):
            spec = future_map[future]
            try:
                payload = future.result()
            except Exception as exc:
                payload = {
                    'ok': False,
                    'error': str(exc),
                    'checked_at': datetime.now(timezone.utc).isoformat(),
                }
            results[spec['id']] = payload
    return results
