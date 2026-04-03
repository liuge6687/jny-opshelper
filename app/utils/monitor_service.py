from datetime import datetime, timedelta, timezone
from threading import Lock

from flask import current_app

from ..extensions import db
from ..models import AuditLog, Host, NodeMetric, PodMetric
from .alert_service import AlertService

_cleanup_lock = Lock()
_last_cleanup_at = None


def record_system_snapshot(metrics: dict, node_name: str = 'local-node'):
    """Persist metrics and evaluate threshold alerts."""
    if not metrics:
        return

    record = NodeMetric(
        node_name=node_name,
        cpu_usage_percent=float(metrics.get('cpu', 0) or 0),
        memory_usage_percent=float(metrics.get('memory', 0) or 0),
        disk_usage_percent=float(metrics.get('disk', 0) or 0),
        network_tx=float(metrics.get('net_sent', 0) or 0),
        network_rx=float(metrics.get('net_recv', 0) or 0),
        status='Ready',
    )
    db.session.add(record)
    db.session.commit()

    AlertService.check_node_metrics(
        node_name=node_name,
        metrics={
            'cpu_usage_percent': record.cpu_usage_percent,
            'memory_usage_percent': record.memory_usage_percent,
            'disk_usage_percent': record.disk_usage_percent,
        },
    )

    cleanup_old_data_if_needed()


def record_host_snapshot(host: Host, payload: dict, run_cleanup: bool = True):
    """Persist managed host metrics, update host check state, and evaluate alerts."""
    if host is None or not payload:
        if run_cleanup:
            cleanup_old_data_if_needed()
        return

    checked_at = _coerce_timestamp(payload.get('checked_at'))
    host.last_check_at = checked_at
    host.last_latency_ms = payload.get('latency_ms')

    if not payload.get('ok'):
        host.last_error = payload.get('error')
        host.status = 'offline'
        db.session.add(host)
        db.session.commit()
        return

    metrics = payload.get('metrics') or {}
    host.last_error = None
    host.status = 'online'
    db.session.add(host)

    record = NodeMetric(
        node_name=host.name,
        cpu_usage_percent=float(metrics.get('cpu', 0) or 0),
        memory_usage_percent=float(metrics.get('memory', 0) or 0),
        memory_capacity=float(metrics.get('memory_total_mb', 0) or 0),
        memory_used=float(metrics.get('memory_used_mb', 0) or 0),
        disk_usage_percent=float(metrics.get('disk', 0) or 0),
        disk_capacity=float(metrics.get('disk_total_bytes', 0) or 0),
        status='Ready',
        timestamp=checked_at,
    )
    db.session.add(record)
    db.session.commit()

    AlertService.check_node_metrics(
        node_name=host.name,
        metrics={
            'cpu_usage_percent': record.cpu_usage_percent,
            'memory_usage_percent': record.memory_usage_percent,
            'disk_usage_percent': record.disk_usage_percent,
        },
    )

    if run_cleanup:
        cleanup_old_data_if_needed()


def get_recent_history(minutes: int = 60, limit: int = 600):
    safe_minutes = max(1, min(int(minutes), 24 * 60))
    safe_limit = max(10, min(int(limit), 5000))
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=safe_minutes)

    rows = (
        NodeMetric.query.filter(NodeMetric.timestamp >= cutoff)
        .order_by(NodeMetric.timestamp.asc())
        .limit(safe_limit)
        .all()
    )
    return [
        {
            'timestamp': row.timestamp.isoformat() if row.timestamp else None,
            'cpu': row.cpu_usage_percent,
            'memory': row.memory_usage_percent,
            'disk': row.disk_usage_percent,
            'net_sent': row.network_tx,
            'net_recv': row.network_rx,
            'node': row.node_name,
        }
        for row in rows
    ]


def get_alert_overview():
    active = AlertService.get_active_alerts(limit=50)
    stats = AlertService.get_alert_stats()
    return {
        'stats': stats,
        'active': [item.to_dict() for item in active],
    }


def cleanup_old_data_if_needed(interval_minutes: int = 15):
    global _last_cleanup_at

    with _cleanup_lock:
        now = datetime.now(timezone.utc)
        if _last_cleanup_at and (now - _last_cleanup_at) < timedelta(minutes=interval_minutes):
            return
        _last_cleanup_at = now

    metric_retention = int(current_app.config.get('METRICS_RETENTION_DAYS', 30))
    audit_retention = int(current_app.config.get('AUDIT_LOG_RETENTION_DAYS', 180))
    metric_cutoff = now - timedelta(days=metric_retention)
    audit_cutoff = now - timedelta(days=audit_retention)

    NodeMetric.query.filter(NodeMetric.timestamp < metric_cutoff).delete(synchronize_session=False)
    PodMetric.query.filter(PodMetric.timestamp < metric_cutoff).delete(synchronize_session=False)
    AuditLog.query.filter(AuditLog.created_at < audit_cutoff).delete(synchronize_session=False)
    db.session.commit()

    AlertService.cleanup_old_alerts(retention_days=audit_retention)


def _coerce_timestamp(value):
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            pass
    return datetime.now(timezone.utc)
