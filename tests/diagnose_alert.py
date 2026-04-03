"""
告警系统诊断脚本
检查为什么告警没有触发
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app
from app.extensions import db
from app.models import Alert, AlertRule, NodeMetric, Host
from app.utils.alert_service import AlertService


def diagnose():
    app = create_app()
    
    with app.app_context():
        print("=" * 60)
        print("🔍 告警系统诊断")
        print("=" * 60)
        
        # 1. 检查告警规则
        print("\n📋 1. 告警规则状态:")
        rules = AlertRule.query.all()
        if not rules:
            print("   ❌ 没有找到告警规则！")
        else:
            for rule in rules:
                status = "✅ 启用" if rule.enabled else "❌ 禁用"
                print(f"   [{status}] {rule.name}")
                print(f"       指标类型: {rule.metric_type}")
                print(f"       操作符: {rule.operator}")
                print(f"       阈值: {rule.threshold}")
                print(f"       级别: {rule.level}")
                print(f"       目标: {rule.target or '(无限制)'}")
                print()
        
        # 2. 检查内存相关的规则
        print("\n📋 2. 内存告警规则详情:")
        memory_rules = AlertRule.query.filter_by(metric_type='memory').all()
        if not memory_rules:
            print("   ❌ 没有找到内存告警规则！")
        else:
            for rule in memory_rules:
                print(f"   规则: {rule.name}")
                print(f"   启用: {rule.enabled}")
                print(f"   阈值: {rule.threshold}%")
                print(f"   条件: 内存 {rule.operator} {rule.threshold}%")
        
        # 3. 检查主机指标
        print("\n📋 3. 最近采集的主机指标:")
        recent_metrics = NodeMetric.query.order_by(NodeMetric.timestamp.desc()).limit(5).all()
        if not recent_metrics:
            print("   ❌ 没有找到任何指标数据！")
        else:
            for m in recent_metrics:
                print(f"   节点: {m.node_name}")
                print(f"   CPU: {m.cpu_usage_percent}%")
                print(f"   内存: {m.memory_usage_percent}%")
                print(f"   磁盘: {m.disk_usage_percent}%")
                print(f"   时间: {m.timestamp}")
                print()
        
        # 4. 检查当前告警
        print("\n📋 4. 当前告警状态:")
        active_alerts = Alert.query.filter(Alert.status.in_(['firing', 'acknowledged'])).all()
        if not active_alerts:
            print("   ✅ 没有活跃告警")
        else:
            for alert in active_alerts:
                print(f"   [{alert.level}] {alert.title}")
                print(f"       目标: {alert.target}")
                print(f"       状态: {alert.status}")
                print()
        
        # 5. 模拟测试
        print("\n📋 5. 模拟告警测试:")
        test_metrics = {
            'cpu_usage_percent': 85,   # 假设CPU 85%
            'memory_usage_percent': 92, # 假设内存 92%
            'disk_usage_percent': 50,
        }
        print(f"   测试数据: {test_metrics}")
        
        alerts = AlertService.check_node_metrics('test-node', test_metrics)
        if alerts:
            print(f"   ✅ 触发了 {len(alerts)} 个告警:")
            for a in alerts:
                print(f"      - [{a.level}] {a.title}: {a.message}")
        else:
            print("   ❌ 没有触发告警")
            print("\n   可能原因:")
            print("   1. 告警规则已存在且未恢复")
            print("   2. 告警规则已禁用")
            print("   3. 告警规则阈值不在触发范围")
        
        # 6. 检查主机
        print("\n📋 6. 已添加的主机:")
        hosts = Host.query.all()
        for h in hosts:
            print(f"   ID:{h.id} | {h.name} | {h.hostname} | 状态:{h.status} | 活跃:{h.is_active}")
        
        print("\n" + "=" * 60)
        print("诊断完成")
        print("=" * 60)


if __name__ == "__main__":
    diagnose()
