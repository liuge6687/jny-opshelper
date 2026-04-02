from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from flask import current_app
from sqlalchemy import and_

from ..extensions import db
from ..models import Alert, AlertRule
from .notification_service import NotificationService


class AlertLevel:
    INFO = 'info'
    WARNING = 'warning'
    CRITICAL = 'critical'

    LEVEL_VALUE = {
        INFO: 1,
        WARNING: 2,
        CRITICAL: 3,
    }


class AlertService:
    """Threshold-based alerting service."""

    DEFAULT_THRESHOLDS = {
        'cpu': {'warning': 70, 'critical': 85},
        'memory': {'warning': 80, 'critical': 90},
        'disk': {'warning': 80, 'critical': 90},
        'pod_memory': {'warning': 85, 'critical': 95},
        'pod_restart': {'warning': 3, 'critical': 5},
    }

    @classmethod
    def check_node_metrics(cls, node_name: str, metrics: Dict) -> List[Alert]:
        rules = AlertRule.query.filter_by(enabled=True).all()
        alerts = []

        checks = [
            ('cpu', metrics.get('cpu_usage_percent'), f'Node {node_name} CPU usage high'),
            ('memory', metrics.get('memory_usage_percent'), f'Node {node_name} memory usage high'),
            ('disk', metrics.get('disk_usage_percent'), f'Node {node_name} disk usage high'),
        ]

        for metric_type, value, title in checks:
            if value is None:
                continue
            alerts.extend(
                cls._check_threshold(
                    metric_type=metric_type,
                    value=float(value),
                    rules=rules,
                    title=title,
                    message=f'{metric_type} usage is {float(value):.1f}%',
                    target=node_name,
                    namespace='system',
                )
            )

        return alerts

    @classmethod
    def check_pod_metrics(cls, pod_name: str, namespace: str, metrics: Dict) -> List[Alert]:
        rules = AlertRule.query.filter_by(enabled=True).all()
        alerts = []

        memory_value = metrics.get('memory_usage_percent')
        if memory_value is not None:
            alerts.extend(
                cls._check_threshold(
                    metric_type='pod_memory',
                    value=float(memory_value),
                    rules=rules,
                    title=f'Pod {pod_name} memory usage high',
                    message=f'pod memory usage is {float(memory_value):.1f}%',
                    target=pod_name,
                    namespace=namespace,
                )
            )

        restart_count = metrics.get('restart_count')
        if restart_count is not None:
            alerts.extend(
                cls._check_threshold(
                    metric_type='pod_restart',
                    value=float(restart_count),
                    rules=rules,
                    title=f'Pod {pod_name} restarted frequently',
                    message=f'pod restart count is {int(restart_count)}',
                    target=pod_name,
                    namespace=namespace,
                )
            )

        status = metrics.get('status')
        if status in {'CrashLoopBackOff', 'Error', 'Failed', 'Unknown'}:
            for rule in rules:
                if rule.metric_type != 'pod_status':
                    continue
                existing = cls._get_firing(rule.id, pod_name, namespace)
                if existing:
                    continue
                alert = Alert(
                    rule_id=rule.id,
                    title=f'Pod {pod_name} status abnormal',
                    message=f'current status: {status}',
                    level='critical',
                    target=pod_name,
                    namespace=namespace,
                    metric_value=0,
                    status='firing',
                    fired_at=datetime.now(timezone.utc),
                )
                db.session.add(alert)
                alerts.append(alert)

        if alerts:
            db.session.commit()
            for alert in alerts:
                NotificationService.notify_alert_event(alert, 'firing')
        return alerts

    @classmethod
    def _check_threshold(
        cls,
        metric_type: str,
        value: float,
        rules: List[AlertRule],
        title: str,
        message: str,
        target: str,
        namespace: Optional[str] = None,
    ) -> List[Alert]:
        alerts = []
        resolved_alerts = []
        for rule in rules:
            if rule.metric_type != metric_type:
                continue
            if rule.target and rule.target != target:
                continue

            triggered = cls._evaluate_condition(value, rule.operator, rule.threshold)
            existing = cls._get_firing(rule.id, target, namespace)

            if triggered:
                if existing:
                    existing.metric_value = value
                    existing.message = message
                    db.session.add(existing)
                else:
                    alert = Alert(
                        rule_id=rule.id,
                        title=title or rule.name,
                        message=message,
                        level=rule.level,
                        target=target,
                        namespace=namespace,
                        metric_value=value,
                        status='firing',
                        fired_at=datetime.now(timezone.utc),
                    )
                    db.session.add(alert)
                    alerts.append(alert)
            elif existing:
                existing.status = 'resolved'
                existing.resolved_at = datetime.now(timezone.utc)
                db.session.add(existing)
                resolved_alerts.append(existing)

        if alerts:
            db.session.commit()
            for alert in alerts:
                NotificationService.notify_alert_event(alert, 'firing')
        else:
            db.session.flush()

        if resolved_alerts:
            db.session.commit()
            for alert in resolved_alerts:
                NotificationService.notify_alert_event(alert, 'resolved')

        return alerts

    @staticmethod
    def _get_firing(rule_id: int, target: str, namespace: Optional[str]) -> Optional[Alert]:
        return Alert.query.filter(
            and_(
                Alert.rule_id == rule_id,
                Alert.target == target,
                Alert.namespace == namespace,
                Alert.status == 'firing',
            )
        ).first()

    @staticmethod
    def _evaluate_condition(value: float, operator: str, threshold: float) -> bool:
        operators = {
            '>': lambda v, t: v > t,
            '<': lambda v, t: v < t,
            '>=': lambda v, t: v >= t,
            '<=': lambda v, t: v <= t,
            '==': lambda v, t: v == t,
            '!=': lambda v, t: v != t,
        }
        func = operators.get(operator)
        return func(value, threshold) if func else False

    @classmethod
    def resolve_alert(cls, alert_id: int) -> bool:
        alert = Alert.query.get(alert_id)
        if alert and alert.status in {'firing', 'acknowledged'}:
            alert.status = 'resolved'
            alert.resolved_at = datetime.now(timezone.utc)
            db.session.commit()
            NotificationService.notify_alert_event(alert, 'resolved')
            return True
        return False

    @classmethod
    def acknowledge_alert(cls, alert_id: int, user_id: int) -> bool:
        alert = Alert.query.get(alert_id)
        if alert and alert.status == 'firing':
            alert.status = 'acknowledged'
            alert.acknowledged_by = user_id
            alert.acknowledged_at = datetime.now(timezone.utc)
            db.session.commit()
            NotificationService.notify_alert_event(alert, 'acknowledged')
            return True
        return False

    @classmethod
    def get_active_alerts(cls, level: str = None, limit: int = 100) -> List[Alert]:
        query = Alert.query.filter(Alert.status.in_(['firing', 'acknowledged']))
        if level:
            query = query.filter(Alert.level == level)
        return query.order_by(Alert.fired_at.desc()).limit(limit).all()

    @classmethod
    def get_alert_stats(cls) -> Dict:
        total = Alert.query.count()
        firing = Alert.query.filter_by(status='firing').count()
        acknowledged = Alert.query.filter_by(status='acknowledged').count()

        by_level = {}
        for level in ['info', 'warning', 'critical']:
            by_level[level] = Alert.query.filter(
                and_(Alert.level == level, Alert.status.in_(['firing', 'acknowledged']))
            ).count()

        today = datetime.now(timezone.utc).date()
        today_alerts = Alert.query.filter(db.func.date(Alert.fired_at) == today).count()

        return {
            'total': total,
            'firing': firing,
            'acknowledged': acknowledged,
            'by_level': by_level,
            'today': today_alerts,
        }

    @classmethod
    def cleanup_old_alerts(cls, retention_days: int = None):
        if retention_days is None:
            retention_days = current_app.config.get('AUDIT_LOG_RETENTION_DAYS', 180)

        cutoff_date = datetime.now(timezone.utc) - timedelta(days=int(retention_days))
        deleted = Alert.query.filter(
            and_(Alert.status == 'resolved', Alert.resolved_at < cutoff_date)
        ).delete(synchronize_session=False)
        db.session.commit()
        return deleted


class ThresholdHelper:
    @classmethod
    def get_default_threshold(cls, metric_type: str, level: str = 'warning') -> float:
        thresholds = AlertService.DEFAULT_THRESHOLDS.get(metric_type, {})
        return thresholds.get(level, 0)

    @staticmethod
    def format_metric_value(metric_type: str, value: float) -> str:
        if metric_type in ['cpu', 'memory', 'disk', 'pod_memory']:
            return f'{value:.1f}%'
        if metric_type == 'pod_restart':
            return f'{int(value)} times'
        return str(value)

    @staticmethod
    def get_level_color(level: str) -> str:
        return {
            'info': '#17a2b8',
            'warning': '#ffc107',
            'critical': '#dc3545',
        }.get(level, '#6c757d')

    @staticmethod
    def get_level_icon(level: str) -> str:
        return {
            'info': 'bi-info-circle',
            'warning': 'bi-exclamation-triangle',
            'critical': 'bi-exclamation-octagon',
        }.get(level, 'bi-question-circle')
