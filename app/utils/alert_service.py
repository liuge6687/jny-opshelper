# -*- coding: utf-8 -*-
"""
告警服务 - 监控阈值检测与告警通知
"""

from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional
from flask import current_app
from sqlalchemy import and_, or_
from ..extensions import db
from ..models import AlertRule, Alert, NodeMetric, PodMetric


class AlertLevel:
    """告警级别"""
    INFO = 'info'
    WARNING = 'warning'
    CRITICAL = 'critical'
    
    LEVEL_VALUE = {
        INFO: 1,
        WARNING: 2,
        CRITICAL: 3
    }


class AlertService:
    """告警服务"""
    
    # 默认阈值配置
    DEFAULT_THRESHOLDS = {
        'cpu': {
            'warning': 70,
            'critical': 85
        },
        'memory': {
            'warning': 80,
            'critical': 90
        },
        'disk': {
            'warning': 80,
            'critical': 90
        },
        'pod_memory': {
            'warning': 85,
            'critical': 95
        },
        'pod_restart': {
            'warning': 3,
            'critical': 5
        }
    }
    
    @classmethod
    def check_node_metrics(cls, node_name: str, metrics: Dict) -> List[Alert]:
        """
        检查节点指标并触发告警
        
        Args:
            node_name: 节点名称
            metrics: 指标数据
            
        Returns:
            告警列表
        """
        alerts = []
        
        # 获取当前活跃告警规则
        rules = AlertRule.query.filter_by(enabled=True).all()
        
        # CPU 检查
        if 'cpu_usage_percent' in metrics:
            cpu_value = metrics['cpu_usage_percent']
            alerts.extend(cls._check_threshold(
                node_name=node_name,
                metric_type='cpu',
                value=cpu_value,
                rules=rules,
                title=f'节点 {node_name} CPU 使用率过高',
                message=f'CPU 使用率达到 {cpu_value}%'
            ))
        
        # 内存检查
        if 'memory_usage_percent' in metrics:
            mem_value = metrics['memory_usage_percent']
            alerts.extend(cls._check_threshold(
                node_name=node_name,
                metric_type='memory',
                value=mem_value,
                rules=rules,
                title=f'节点 {node_name} 内存使用率过高',
                message=f'内存使用率达到 {mem_value}%'
            ))
        
        # 磁盘检查
        if 'disk_usage_percent' in metrics:
            disk_value = metrics['disk_usage_percent']
            alerts.extend(cls._check_threshold(
                node_name=node_name,
                metric_type='disk',
                value=disk_value,
                rules=rules,
                title=f'节点 {node_name} 磁盘使用率过高',
                message=f'磁盘使用率达到 {disk_value}%'
            ))
        
        return alerts
    
    @classmethod
    def check_pod_metrics(cls, pod_name: str, namespace: str, metrics: Dict) -> List[Alert]:
        """
        检查 Pod 指标并触发告警
        
        Args:
            pod_name: Pod 名称
            namespace: 命名空间
            metrics: 指标数据
            
        Returns:
            告警列表
        """
        alerts = []
        rules = AlertRule.query.filter_by(enabled=True).all()
        
        # 内存检查
        if 'memory_usage_percent' in metrics:
            mem_value = metrics['memory_usage_percent']
            alerts.extend(cls._check_threshold(
                target=pod_name,
                namespace=namespace,
                metric_type='pod_memory',
                value=mem_value,
                rules=rules,
                title=f'Pod {pod_name} 内存使用率过高',
                message=f'内存使用率达到 {mem_value}%'
            ))
        
        # 重启次数检查
        if 'restart_count' in metrics:
            restart_count = metrics['restart_count']
            alerts.extend(cls._check_threshold(
                target=pod_name,
                namespace=namespace,
                metric_type='pod_restart',
                value=restart_count,
                rules=rules,
                title=f'Pod {pod_name} 重启次数过多',
                message=f'重启次数达到 {restart_count} 次'
            ))
        
        # Pod 状态检查
        if 'status' in metrics:
            status = metrics['status']
            if status in ['CrashLoopBackOff', 'Error', 'Failed', 'Unknown']:
                alerts.extend(cls._check_pod_status(
                    pod_name=pod_name,
                    namespace=namespace,
                    status=status,
                    rules=rules
                ))
        
        return alerts
    
    @classmethod
    def _check_threshold(cls, node_name: str = None, target: str = None,
                        namespace: str = None, metric_type: str = None,
                        value: float = None, rules: List[AlertRule] = None,
                        title: str = None, message: str = None) -> List[Alert]:
        """检查阈值并生成告警"""
        alerts = []
        
        for rule in rules:
            # 检查规则是否匹配
            if rule.metric_type != metric_type:
                continue
            
            # 检查目标是否匹配
            if node_name and rule.target and node_name != rule.target:
                continue
            if target and rule.target and target != rule.target:
                continue
            
            # 检查是否满足触发条件
            triggered = cls._evaluate_condition(value, rule.operator, rule.threshold)
            
            if triggered:
                # 检查是否已存在未解决的告警
                existing = Alert.query.filter(
                    and_(
                        Alert.rule_id == rule.id,
                        Alert.target == (node_name or target),
                        Alert.namespace == namespace,
                        Alert.status == 'firing'
                    )
                ).first()
                
                if existing:
                    # 更新告警
                    existing.metric_value = value
                    db.session.add(existing)
                else:
                    # 创建新告警
                    alert = Alert(
                        rule_id=rule.id,
                        title=title or rule.name,
                        message=message,
                        level=rule.level,
                        target=node_name or target,
                        namespace=namespace,
                        metric_value=value,
                        status='firing',
                        fired_at=datetime.now(timezone.utc)
                    )
                    db.session.add(alert)
                    alerts.append(alert)
        
        if alerts:
            db.session.commit()
        
        return alerts
    
    @classmethod
    def _check_pod_status(cls, pod_name: str, namespace: str, 
                         status: str, rules: List[AlertRule]) -> List[Alert]:
        """检查 Pod 状态并生成告警"""
        alerts = []
        
        # 检查是否有相关规则
        for rule in rules:
            if rule.metric_type != 'pod_status':
                continue
            
            # 创建告警
            alert = Alert(
                rule_id=rule.id,
                title=f'Pod {pod_name} 状态异常',
                message=f'Pod 状态: {status}',
                level='critical',
                target=pod_name,
                namespace=namespace,
                metric_value=0,
                status='firing',
                fired_at=datetime.now(timezone.utc)
            )
            db.session.add(alert)
            alerts.append(alert)
        
        if alerts:
            db.session.commit()
        
        return alerts
    
    @classmethod
    def _evaluate_condition(cls, value: float, operator: str, threshold: float) -> bool:
        """评估条件"""
        operators = {
            '>': lambda v, t: v > t,
            '<': lambda v, t: v < t,
            '>=': lambda v, t: v >= t,
            '<=': lambda v, t: v <= t,
            '==': lambda v, t: v == t,
            '!=': lambda v, t: v != t
        }
        
        func = operators.get(operator)
        if func:
            return func(value, threshold)
        return False
    
    @classmethod
    def resolve_alert(cls, alert_id: int) -> bool:
        """
        解决告警
        
        Args:
            alert_id: 告警 ID
            
        Returns:
            是否成功
        """
        alert = Alert.query.get(alert_id)
        if alert and alert.status == 'firing':
            alert.status = 'resolved'
            alert.resolved_at = datetime.now(timezone.utc)
            db.session.commit()
            return True
        return False
    
    @classmethod
    def acknowledge_alert(cls, alert_id: int, user_id: int) -> bool:
        """
        确认告警
        
        Args:
            alert_id: 告警 ID
            user_id: 用户 ID
            
        Returns:
            是否成功
        """
        alert = Alert.query.get(alert_id)
        if alert:
            alert.status = 'acknowledged'
            alert.acknowledged_by = user_id
            alert.acknowledged_at = datetime.now(timezone.utc)
            db.session.commit()
            return True
        return False
    
    @classmethod
    def get_active_alerts(cls, level: str = None, limit: int = 100) -> List[Alert]:
        """
        获取活跃告警
        
        Args:
            level: 告警级别过滤
            limit: 返回数量限制
            
        Returns:
            告警列表
        """
        query = Alert.query.filter(Alert.status.in_(['firing', 'acknowledged']))
        
        if level:
            query = query.filter(Alert.level == level)
        
        return query.order_by(Alert.fired_at.desc()).limit(limit).all()
    
    @classmethod
    def get_alert_stats(cls) -> Dict:
        """
        获取告警统计
        
        Returns:
            统计信息
        """
        # 总告警数
        total = Alert.query.count()
        
        # 活跃告警
        firing = Alert.query.filter_by(status='firing').count()
        acknowledged = Alert.query.filter_by(status='acknowledged').count()
        
        # 按级别统计
        by_level = {}
        for level in ['info', 'warning', 'critical']:
            count = Alert.query.filter(
                and_(
                    Alert.level == level,
                    Alert.status == 'firing'
                )
            ).count()
            by_level[level] = count
        
        # 今日告警
        today = datetime.now(timezone.utc).date()
        today_alerts = Alert.query.filter(
            db.func.date(Alert.fired_at) == today
        ).count()
        
        return {
            'total': total,
            'firing': firing,
            'acknowledged': acknowledged,
            'by_level': by_level,
            'today': today_alerts
        }
    
    @classmethod
    def cleanup_old_alerts(cls, retention_days: int = None):
        """
        清理旧告警记录
        
        Args:
            retention_days: 保留天数
        """
        if retention_days is None:
            retention_days = current_app.config.get('AUDIT_LOG_RETENTION_DAYS', 90)
        
        cutoff_date = datetime.now(timezone.utc) - timedelta(days=retention_days)
        
        # 删除已解决的旧告警
        deleted = Alert.query.filter(
            and_(
                Alert.status == 'resolved',
                Alert.resolved_at < cutoff_date
            )
        ).delete()
        
        db.session.commit()
        return deleted


class ThresholdHelper:
    """阈值辅助工具"""
    
    @classmethod
    def get_default_threshold(cls, metric_type: str, level: str = 'warning') -> float:
        """获取默认阈值"""
        thresholds = cls.DEFAULT_THRESHOLDS.get(metric_type, {})
        return thresholds.get(level, 0)
    
    @classmethod
    def format_metric_value(cls, metric_type: str, value: float) -> str:
        """格式化指标值显示"""
        if metric_type in ['cpu', 'memory', 'disk', 'pod_memory']:
            return f'{value:.1f}%'
        elif metric_type in ['pod_restart']:
            return f'{int(value)} 次'
        else:
            return str(value)
    
    @classmethod
    def get_level_color(cls, level: str) -> str:
        """获取级别颜色"""
        colors = {
            'info': '#17a2b8',
            'warning': '#ffc107',
            'critical': '#dc3545'
        }
        return colors.get(level, '#6c757d')
    
    @classmethod
    def get_level_icon(cls, level: str) -> str:
        """获取级别图标"""
        icons = {
            'info': 'bi-info-circle',
            'warning': 'bi-exclamation-triangle',
            'critical': 'bi-exclamation-octagon'
        }
        return icons.get(level, 'bi-question-circle')
