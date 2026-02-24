import re
from typing import Dict, Optional, Tuple


class RiskLevel:
    SAFE = 'safe'
    LOW = 'low'
    MEDIUM = 'medium'
    HIGH = 'high'
    CRITICAL = 'critical'


class K8sSecurityService:
    """Kubernetes operation safety helpers for beginner-friendly guidance."""

    HIGH_RISK_ACTIONS = {
        'delete_pod': {
            'risk_level': RiskLevel.HIGH,
            'warning': '删除 Pod 可能中断流量或正在进行中的请求。',
            'suggestion': '删除前请先确认副本数与 Service 端点状态。',
            'confirmation_required': True,
        },
        'delete_service': {
            'risk_level': RiskLevel.HIGH,
            'warning': '删除 Service 可能导致集群内或外部访问中断。',
            'suggestion': '删除前请确认已有可替代的流量入口。',
            'confirmation_required': True,
        },
        'delete_configmap': {
            'risk_level': RiskLevel.MEDIUM,
            'warning': '删除 ConfigMap 可能导致工作负载使用无效配置。',
            'suggestion': '请先确认配置已停用或已完成替换。',
            'confirmation_required': True,
        },
        'delete_ingress': {
            'risk_level': RiskLevel.HIGH,
            'warning': '删除 Ingress 会中断外部 HTTP(S) 路由。',
            'suggestion': '请先准备替代 Ingress 或 DNS 回退方案。',
            'confirmation_required': True,
        },
        'delete_namespace': {
            'risk_level': RiskLevel.CRITICAL,
            'warning': '删除命名空间会移除其下全部资源。',
            'suggestion': '继续前请完整备份 YAML 清单与相关数据。',
            'confirmation_required': True,
        },
    }

    DANGEROUS_KEYWORDS = [
        'rm -rf',
        'delete namespace',
        '--force',
        'drop database',
        'truncate table',
    ]

    OPERATION_GUIDES = {
        'get_pod': {
            'title': '查看 Pod 状态',
            'command': 'kubectl get pods -n <namespace>',
            'description': '列出指定命名空间下的 Pod。',
            'tips': ['使用 -o wide 查看节点与 IP 信息', '使用 -o yaml 查看完整资源清单'],
        },
        'describe_pod': {
            'title': '排查 Pod 详情',
            'command': 'kubectl describe pod <pod-name> -n <namespace>',
            'description': '查看事件、调度与运行时异常。',
            'tips': ['重点关注 Events 字段定位根因', '检查镜像拉取与探针配置'],
        },
        'logs': {
            'title': '查看 Pod 日志',
            'command': 'kubectl logs <pod-name> -n <namespace>',
            'description': '读取容器运行日志。',
            'tips': ['使用 -f 持续跟踪日志', '重启场景可使用 --previous 查看历史日志'],
        },
        'apply': {
            'title': '安全应用变更',
            'command': 'kubectl apply -f <manifest.yaml>',
            'description': '以声明式方式创建或更新资源。',
            'tips': ['先执行 --dry-run=client 预演', '支持时优先使用 --dry-run=server'],
        },
        'scale': {
            'title': '伸缩工作负载',
            'command': 'kubectl scale deployment <name> --replicas=<num> -n <namespace>',
            'description': '调整副本数量。',
            'tips': ['尽量在低峰时段扩缩容', '确认 HPA/自动扩缩容策略是否冲突'],
        },
    }

    @classmethod
    def check_operation_risk(
        cls,
        action: str,
        target: str = None,
        namespace: str = None,
        user_role: str = None,
    ) -> Dict:
        result = {
            'risk_level': RiskLevel.SAFE,
            'is_safe': True,
            'warning': '',
            'suggestion': '',
            'confirmation_required': False,
            'can_execute': True,
            'message': '',
            'target': target,
            'namespace': namespace,
        }

        config = cls.HIGH_RISK_ACTIONS.get(action)
        if not config:
            return result

        result['risk_level'] = config['risk_level']
        result['is_safe'] = False
        result['warning'] = config.get('warning', '')
        result['suggestion'] = config.get('suggestion', '')
        result['confirmation_required'] = bool(config.get('confirmation_required'))

        normalized_role = (user_role or '').lower()
        if normalized_role == 'viewer':
            result['can_execute'] = False
            result['message'] = '当前角色不允许执行该操作。'
        elif normalized_role == 'operator' and config['risk_level'] == RiskLevel.CRITICAL:
            result['can_execute'] = False
            result['message'] = '仅管理员可执行集群级高危操作。'

        return result

    @classmethod
    def check_command_safety(cls, command: str) -> Tuple[bool, str]:
        lowered = (command or '').lower()
        for keyword in cls.DANGEROUS_KEYWORDS:
            if keyword in lowered:
                return False, f'Detected risky command keyword: {keyword}'
        return True, ''

    @classmethod
    def get_operation_guide(cls, action: str) -> Optional[Dict]:
        return cls.OPERATION_GUIDES.get(action)

    @classmethod
    def get_all_guides(cls) -> Dict:
        return cls.OPERATION_GUIDES


class CommandFilter:
    ALLOWED_PATTERN = re.compile(r'^[a-zA-Z0-9_\-./:=,\s]+$')
    DANGEROUS_PATTERNS = [
        r';\s*',
        r'&&\s*',
        r'\|\s*',
        r'`',
        r'\$\(',
        r'\b(eval|exec)\b',
    ]

    @classmethod
    def filter_command(cls, command: str) -> Tuple[bool, str]:
        if not command:
            return False, 'Command cannot be empty.'
        if len(command) > 1000:
            return False, 'Command is too long.'
        if not cls.ALLOWED_PATTERN.match(command):
            return False, 'Command contains disallowed characters.'

        for pattern in cls.DANGEROUS_PATTERNS:
            if re.search(pattern, command, re.IGNORECASE):
                return False, 'Command contains dangerous shell pattern.'

        return True, ''

    @classmethod
    def sanitize_input(cls, user_input: str) -> str:
        if not user_input:
            return ''
        sanitized = re.sub(r'[\x00-\x1F\x7F]', '', user_input)
        sanitized = re.sub(r'[\n\r]', '', sanitized)
        return sanitized.strip()
