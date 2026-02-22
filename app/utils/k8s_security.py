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
            'warning': 'Deleting a Pod can interrupt traffic or in-flight requests.',
            'suggestion': 'Check replica count and service endpoints before deleting.',
            'confirmation_required': True,
        },
        'delete_service': {
            'risk_level': RiskLevel.HIGH,
            'warning': 'Deleting a Service can break cluster or external access.',
            'suggestion': 'Verify an alternative traffic entry path before deleting.',
            'confirmation_required': True,
        },
        'delete_configmap': {
            'risk_level': RiskLevel.MEDIUM,
            'warning': 'Deleting a ConfigMap may cause workloads to use invalid config.',
            'suggestion': 'Confirm the config is unused or already replaced.',
            'confirmation_required': True,
        },
        'delete_ingress': {
            'risk_level': RiskLevel.HIGH,
            'warning': 'Deleting an Ingress breaks external HTTP(S) routing.',
            'suggestion': 'Prepare a replacement Ingress or DNS fallback first.',
            'confirmation_required': True,
        },
        'delete_namespace': {
            'risk_level': RiskLevel.CRITICAL,
            'warning': 'Deleting a namespace removes all namespaced resources.',
            'suggestion': 'Back up all manifests and data before continuing.',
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
            'title': 'View Pod status',
            'command': 'kubectl get pods -n <namespace>',
            'description': 'List Pods in a namespace.',
            'tips': ['Use -o wide for node/IP details', 'Use -o yaml for full manifest'],
        },
        'describe_pod': {
            'title': 'Inspect Pod details',
            'command': 'kubectl describe pod <pod-name> -n <namespace>',
            'description': 'Check events and scheduling/runtime issues.',
            'tips': ['Focus on Events for root cause', 'Check image pull and probes'],
        },
        'logs': {
            'title': 'Read Pod logs',
            'command': 'kubectl logs <pod-name> -n <namespace>',
            'description': 'Read container runtime logs.',
            'tips': ['Use -f to follow', 'Use --previous for restarted container logs'],
        },
        'apply': {
            'title': 'Apply changes safely',
            'command': 'kubectl apply -f <manifest.yaml>',
            'description': 'Create or update resources declaratively.',
            'tips': ['Run --dry-run=client first', 'Use --dry-run=server when available'],
        },
        'scale': {
            'title': 'Scale workload',
            'command': 'kubectl scale deployment <name> --replicas=<num> -n <namespace>',
            'description': 'Adjust workload replicas.',
            'tips': ['Scale during low traffic window', 'Verify HPA/autoscaler interactions'],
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
            result['message'] = 'Current role does not allow this operation.'
        elif normalized_role == 'operator' and config['risk_level'] == RiskLevel.CRITICAL:
            result['can_execute'] = False
            result['message'] = 'Only admin can execute critical cluster-level operations.'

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
