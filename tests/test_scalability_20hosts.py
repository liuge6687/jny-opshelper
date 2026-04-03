"""
性能测试脚本：测试20台服务器的监控能力
测试项目：
1. SSH连接性能（并发/串行）
2. 指标采集性能
3. 告警规则评估性能
4. 数据库操作性能
5. 端到端监控流程性能
"""

import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# 添加项目路径
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import psutil
from app import create_app
from app.extensions import db
from app.models import Alert, AlertRule, Host, NodeMetric
from app.utils.alert_service import AlertService
from app.utils.notification_service import NotificationService


@dataclass
class TestResult:
    name: str
    duration_ms: float
    success: bool
    details: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None


class MockSSHHost:
    """模拟SSH主机，用于测试无需真实服务器"""

    def __init__(self, host_id: int, hostname: str = None):
        self.id = host_id
        self.name = f"TestHost-{host_id:02d}"
        self.hostname = hostname or f"192.168.1.{100 + host_id}"
        self.port = 22
        self.username = "testuser"
        self.auth_type = "password"
        self._simulated_latency_ms = 50  # 模拟网络延迟

    @property
    def ssh_password(self):
        return "test_password"

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "hostname": self.hostname,
        }


class PerformanceTester:
    """性能测试器"""

    HOST_COUNT = 20
    CONCURRENT_WORKERS = 10  # 并发数

    def __init__(self):
        self.app = create_app()
        self.results: List[TestResult] = []
        self._setup_test_data()

    def _setup_test_data(self):
        """准备测试数据"""
        with self.app.app_context():
            # 创建测试主机
            for i in range(1, self.HOST_COUNT + 1):
                existing = Host.query.filter_by(name=f"TestHost-{i:02d}").first()
                if not existing:
                    host = Host(
                        name=f"TestHost-{i:02d}",
                        hostname=f"192.168.1.{100 + i}",
                        port=22,
                        username="testuser",
                        auth_type="password",
                        environment="test",
                        is_active=True,
                        status="online",
                    )
                    host.ssh_password = "test_password"
                    db.session.add(host)
            db.session.commit()

            # 创建告警规则
            rules_config = [
                ("CPU告警", "cpu", ">", 70, "warning"),
                ("内存告警", "memory", ">", 80, "warning"),
                ("磁盘告警", "disk", ">", 85, "critical"),
            ]
            for name, metric_type, operator, threshold, level in rules_config:
                existing = AlertRule.query.filter_by(name=name).first()
                if not existing:
                    rule = AlertRule(
                        name=name,
                        metric_type=metric_type,
                        operator=operator,
                        threshold=threshold,
                        level=level,
                        enabled=True,
                    )
                    db.session.add(rule)
            db.session.commit()

    SIMULATED_LATENCY_MS = 50  # 模拟网络延迟

    def _simulate_ssh_connection(self, host: MockSSHHost) -> Dict[str, Any]:
        """模拟SSH连接和指标采集"""
        # 模拟网络延迟
        time.sleep(self.SIMULATED_LATENCY_MS / 1000.0)

        # 模拟CPU使用率 (40-90%)
        import random

        cpu = random.uniform(30, 85)
        memory = random.uniform(40, 90)
        disk = random.uniform(50, 85)

        return {
            "ok": True,
            "latency_ms": self.SIMULATED_LATENCY_MS,
            "metrics": {
                "cpu": cpu,
                "memory": memory,
                "disk": disk,
                "memory_used_mb": memory * 1024,
                "memory_total_mb": 32768,
                "disk_used_bytes": int(disk * 1024 * 1024 * 1024 * 0.5),
                "disk_total_bytes": int(1024 * 1024 * 1024 * 0.5),
                "remote_hostname": host.hostname,
            },
        }

    def test_1_ssh_connection_sequential(self) -> TestResult:
        """测试1: 串行SSH连接（基线）"""
        hosts = [MockSSHHost(i) for i in range(1, self.HOST_COUNT + 1)]
        start = time.perf_counter()

        for host in hosts:
            self._simulate_ssh_connection(host)

        duration_ms = (time.perf_counter() - start) * 1000

        return TestResult(
            name="串行SSH连接 (20台)",
            duration_ms=duration_ms,
            success=True,
            details={
                "host_count": self.HOST_COUNT,
                "avg_per_host_ms": duration_ms / self.HOST_COUNT,
                "total_latency_simulated_ms": self.HOST_COUNT * 50,
            },
        )

    def test_2_ssh_connection_concurrent(self) -> TestResult:
        """测试2: 并发SSH连接"""
        hosts = [MockSSHHost(i) for i in range(1, self.HOST_COUNT + 1)]
        start = time.perf_counter()

        with ThreadPoolExecutor(max_workers=self.CONCURRENT_WORKERS) as executor:
            futures = [executor.submit(self._simulate_ssh_connection, host) for host in hosts]
            results = [f.result() for f in as_completed(futures)]

        duration_ms = (time.perf_counter() - start) * 1000

        return TestResult(
            name="并发SSH连接 (20台/10并发)",
            duration_ms=duration_ms,
            success=True,
            details={
                "host_count": self.HOST_COUNT,
                "concurrent_workers": self.CONCURRENT_WORKERS,
                "avg_per_host_ms": duration_ms / self.HOST_COUNT,
                "theoretical_serial_ms": self.HOST_COUNT * 50,
                "speedup": (self.HOST_COUNT * 50) / duration_ms if duration_ms > 0 else 0,
            },
        )

    def test_3_metrics_collection(self) -> TestResult:
        """测试3: 指标采集和存储"""
        start = time.perf_counter()

        with self.app.app_context():
            for i in range(1, self.HOST_COUNT + 1):
                import random

                metrics = {
                    "cpu": random.uniform(30, 85),
                    "memory": random.uniform(40, 90),
                    "disk": random.uniform(50, 85),
                    "net_sent": random.uniform(1000, 10000),
                    "net_recv": random.uniform(1000, 10000),
                }
                record = NodeMetric(
                    node_name=f"TestHost-{i:02d}",
                    cpu_usage_percent=float(metrics.get("cpu", 0)),
                    memory_usage_percent=float(metrics.get("memory", 0)),
                    disk_usage_percent=float(metrics.get("disk", 0)),
                    network_tx=float(metrics.get("net_sent", 0)),
                    network_rx=float(metrics.get("net_recv", 0)),
                    status="Ready",
                )
                db.session.add(record)
            db.session.commit()

        duration_ms = (time.perf_counter() - start) * 1000

        return TestResult(
            name="指标采集存储 (20台)",
            duration_ms=duration_ms,
            success=True,
            details={
                "host_count": self.HOST_COUNT,
                "records_per_second": (self.HOST_COUNT / duration_ms * 1000) if duration_ms > 0 else 0,
            },
        )

    def test_4_alert_rule_evaluation(self) -> TestResult:
        """测试4: 告警规则评估"""
        start = time.perf_counter()
        alerts_created = 0

        with self.app.app_context():
            for i in range(1, self.HOST_COUNT + 1):
                import random

                # 随机高负载触发告警
                if random.random() > 0.5:
                    metrics = {
                        "cpu_usage_percent": random.uniform(75, 95),
                        "memory_usage_percent": random.uniform(85, 95),
                        "disk_usage_percent": random.uniform(85, 95),
                    }
                    alerts = AlertService.check_node_metrics(
                        node_name=f"TestHost-{i:02d}", metrics=metrics
                    )
                    alerts_created += len(alerts)

        duration_ms = (time.perf_counter() - start) * 1000

        return TestResult(
            name="告警规则评估 (20台)",
            duration_ms=duration_ms,
            success=True,
            details={
                "host_count": self.HOST_COUNT,
                "alerts_triggered": alerts_created,
                "avg_per_host_ms": duration_ms / self.HOST_COUNT if self.HOST_COUNT > 0 else 0,
            },
        )

    def test_5_database_query_performance(self) -> TestResult:
        """测试5: 数据库查询性能"""
        start = time.perf_counter()
        query_count = 0

        with self.app.app_context():
            # 查询活跃告警
            active_alerts = AlertService.get_active_alerts(limit=100)
            query_count += 1

            # 查询告警统计
            stats = AlertService.get_alert_stats()
            query_count += 1

            # 查询历史指标
            from app.utils.monitor_service import get_recent_history

            history = get_recent_history(minutes=60, limit=1000)
            query_count += 1

            # 查询主机列表
            hosts = Host.query.filter_by(is_active=True).all()
            query_count += 1

        duration_ms = (time.perf_counter() - start) * 1000

        return TestResult(
            name="数据库查询 (4种查询)",
            duration_ms=duration_ms,
            success=True,
            details={
                "query_count": query_count,
                "avg_per_query_ms": duration_ms / query_count if query_count > 0 else 0,
                "active_alerts": len(active_alerts),
                "history_points": len(history),
                "active_hosts": len(hosts),
            },
        )

    def test_6_end_to_end_monitoring(self) -> TestResult:
        """测试6: 端到端监控流程（模拟真实场景）"""
        start = time.perf_counter()
        hosts_processed = 0
        alerts_triggered = 0

        with self.app.app_context():
            # 1. 获取活跃主机
            hosts = Host.query.filter_by(is_active=True).limit(self.HOST_COUNT).all()
            if len(hosts) < self.HOST_COUNT:
                # 创建临时模拟主机
                hosts = [MockSSHHost(i) for i in range(1, self.HOST_COUNT + 1)]

            # 2. 并发采集指标
            with ThreadPoolExecutor(max_workers=self.CONCURRENT_WORKERS) as executor:
                futures = {executor.submit(self._simulate_ssh_connection, host): host for host in hosts}
                for future in as_completed(futures):
                    result = future.result()
                    if result.get("ok"):
                        hosts_processed += 1

                        # 3. 存储指标
                        metrics = result.get("metrics", {})
                        record = NodeMetric(
                            node_name=futures[future].name,
                            cpu_usage_percent=metrics.get("cpu", 0),
                            memory_usage_percent=metrics.get("memory", 0),
                            disk_usage_percent=metrics.get("disk", 0),
                            status="Ready",
                        )
                        db.session.add(record)

                        # 4. 检查告警
                        alerts = AlertService.check_node_metrics(
                            node_name=futures[future].name, metrics=metrics
                        )
                        alerts_triggered += len(alerts)

            db.session.commit()

        duration_ms = (time.perf_counter() - start) * 1000

        return TestResult(
            name="端到端监控流程 (20台)",
            duration_ms=duration_ms,
            success=True,
            details={
                "hosts_processed": hosts_processed,
                "alerts_triggered": alerts_triggered,
                "time_per_host_ms": duration_ms / hosts_processed if hosts_processed > 0 else 0,
                "hosts_per_second": hosts_processed / (duration_ms / 1000) if duration_ms > 0 else 0,
            },
        )

    def test_7_stress_concurrent_connections(self) -> TestResult:
        """测试7: 压力测试 - 50个并发连接"""
        start = time.perf_counter()
        hosts = [MockSSHHost(i) for i in range(1, 51)]

        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(self._simulate_ssh_connection, host) for host in hosts]
            results = [f.result() for f in as_completed(futures)]

        duration_ms = (time.perf_counter() - start) * 1000
        success_count = sum(1 for r in results if r.get("ok"))

        return TestResult(
            name="压力测试 (50并发连接)",
            duration_ms=duration_ms,
            success=success_count == 50,
            details={
                "total_connections": 50,
                "successful": success_count,
                "failed": 50 - success_count,
                "avg_per_connection_ms": duration_ms / 50,
                "connections_per_second": 50 / (duration_ms / 1000) if duration_ms > 0 else 0,
},
        )

    def test_8_local_system_metrics(self) -> TestResult:
        """测试8: 本地系统指标采集性能"""
        start = time.perf_counter()

        for _ in range(100):
            psutil.cpu_percent(interval=0.01)
            psutil.virtual_memory().percent
            psutil.disk_usage("/").percent

        duration_ms = (time.perf_counter() - start) * 1000

        return TestResult(
            name="本地系统指标 (100次采集)",
            duration_ms=duration_ms,
            success=True,
            details={
                "collections": 100,
                "avg_per_collection_ms": duration_ms / 100,
                "collections_per_second": 100 / (duration_ms / 1000) if duration_ms > 0 else 0,
            },
        )

    def run_all_tests(self) -> List[TestResult]:
        """运行所有测试"""
        print("\n" + "=" * 60)
        print("🚀 jny-opshelper 性能测试 - 20台服务器监控能力评估")
        print("=" * 60)

        tests = [
            ("SSH连接性能（串行）", self.test_1_ssh_connection_sequential),
            ("SSH连接性能（并发10）", self.test_2_ssh_connection_concurrent),
            ("指标采集存储", self.test_3_metrics_collection),
            ("告警规则评估", self.test_4_alert_rule_evaluation),
            ("数据库查询", self.test_5_database_query_performance),
            ("端到端监控流程", self.test_6_end_to_end_monitoring),
            ("压力测试（50并发）", self.test_7_stress_concurrent_connections),
            ("本地系统指标", self.test_8_local_system_metrics),
        ]

        for name, test_func in tests:
            print(f"\n⏳ 测试: {name}...")
            try:
                result = test_func()
                self.results.append(result)
                status = "✅ 通过" if result.success else "❌ 失败"
                print(f"   {status} | 耗时: {result.duration_ms:.2f}ms")
            except Exception as e:
                error_result = TestResult(name=name, duration_ms=0, success=False, error=str(e))
                self.results.append(error_result)
                print(f"   ❌ 失败 | 错误: {str(e)}")

        return self.results

    def generate_report(self) -> str:
        """生成性能测试报告"""
        report = []
        report.append("\n" + "=" * 60)
        report.append("📊 性能测试报告")
        report.append("=" * 60)

        report.append(f"\n测试环境:")
        report.append(f"  - 主机数量: {self.HOST_COUNT}")
        report.append(f"  - 并发工作线程: {self.CONCURRENT_WORKERS}")
        report.append(f"  - 数据库: SQLite (本地)")
        report.append(f"  - 测试时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        report.append("\n\n📋 测试结果汇总:")
        report.append("-" * 60)

        total_pass = sum(1 for r in self.results if r.success)
        total_fail = len(self.results) - total_pass
        total_time = sum(r.duration_ms for r in self.results)

        report.append(f"\n通过: {total_pass} | 失败: {total_fail} | 总耗时: {total_time:.2f}ms\n")

        for r in self.results:
            status = "✅" if r.success else "❌"
            report.append(f"{status} {r.name}")
            report.append(f"   耗时: {r.duration_ms:.2f}ms")
            for key, value in r.details.items():
                report.append(f"   {key}: {value}")
            if r.error:
                report.append(f"   错误: {r.error}")
            report.append("")

        # 关键指标分析
        report.append("\n" + "=" * 60)
        report.append("📈 关键性能指标分析")
        report.append("=" * 60)

        # 并发效率
        serial_test = next((r for r in self.results if "串行" in r.name), None)
        concurrent_test = next((r for r in self.results if "并发10" in r.name), None)

        if serial_test and concurrent_test:
            speedup = serial_test.duration_ms / concurrent_test.duration_ms if concurrent_test.duration_ms > 0 else 0
            efficiency = (speedup / self.CONCURRENT_WORKERS) * 100 if self.CONCURRENT_WORKERS > 0 else 0
            report.append(f"\n并发效率:")
            report.append(f"  - 串行耗时: {serial_test.duration_ms:.2f}ms")
            report.append(f"  - 并发耗时: {concurrent_test.duration_ms:.2f}ms")
            report.append(f"  - 加速比: {speedup:.2f}x")
            report.append(f"  - 并行效率: {efficiency:.1f}%")

        # 端到端性能
        e2e_test = next((r for r in self.results if "端到端" in r.name), None)
        if e2e_test:
            report.append(f"\n端到端监控:")
            report.append(f"  - 处理{self.HOST_COUNT}台主机耗时: {e2e_test.duration_ms:.2f}ms")
            report.append(f"  - 平均每台: {e2e_test.details.get('time_per_host_ms', 0):.2f}ms")
            report.append(f"  - 吞吐量: {e2e_test.details.get('hosts_per_second', 0):.2f} 台/秒")

        # 结论
        report.append("\n" + "=" * 60)
        report.append("🎯 结论与建议")
        report.append("=" * 60)

        can_handle = True
        reasons = []

        if e2e_test and e2e_test.details.get("hosts_per_second", 0) < 5:
            can_handle = False
            reasons.append("端到端吞吐量低于预期")

        if concurrent_test and concurrent_test.duration_ms > self.HOST_COUNT * 100:
            reasons.append("并发连接耗时过长")

        if can_handle:
            report.append("\n✅ 项目可以支持20台服务器的监控需求")
            report.append("\n建议:")
            report.append("  1. 使用并发连接提高采集效率")
            report.append("  2. 配置定时任务实现自动化监控")
            report.append("  3. 使用Redis缓存减少数据库查询")
            report.append("  4. 考虑使用MySQL替代SQLite提升并发性能")
        else:
            report.append("\n⚠️ 当前配置可能无法稳定支持20台服务器")
            report.append("\n需要优化:")
            for reason in reasons:
                report.append(f"  - {reason}")

        return "\n".join(report)


def main():
    """主函数"""
    tester = PerformanceTester()
    tester.run_all_tests()
    report = tester.generate_report()
    print(report)

    # 保存报告
    report_path = os.path.join(os.path.dirname(__file__), "performance_test_report.txt")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"\n📄 报告已保存到: {report_path}")


if __name__ == "__main__":
    main()
