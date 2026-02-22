# -*- coding: utf-8 -*-
"""
K8s 操作安全服务 - 风险检查与操作指引
为运维初学者提供操作提示和风险预警
"""

import re
from typing import Dict, List, Tuple, Optional
from flask import current_app


class RiskLevel:
    """风险等级常量"""
    SAFE = 'safe'
    LOW = 'low'
    MEDIUM = 'medium'
    HIGH = 'high'
    CRITICAL = 'critical'


class K8sSecurityService:
    """Kubernetes 操作安全服务"""
    
    # ============ 风险操作定义 ============
    
    # 高风险操作 - 需要二次确认
    HIGH_RISK_ACTIONS = {
        # Pod 操作
        'delete_pod': {
            'risk_level': RiskLevel.HIGH,
            'description': '删除 Pod 会导致服务中断',
            'warning': '此操作将删除 Pod，依赖此 Pod 的服务将中断',
            'suggestion': '建议先查看 Pod 副本数，确保有其他副本接管流量',
            'confirmation_required': True
        },
        'delete_deployment': {
            'risk_level': RiskLevel.CRITICAL,
            'description': '删除 Deployment 会删除所有 Pod 副本',
            'warning': '此操作将删除整个 Deployment 及所有 Pod，不可恢复',
            'suggestion': '请确认是否需要备份数据',
            'confirmation_required': True
        },
        'scale_down': {
            'risk_level': RiskLevel.MEDIUM,
            'description': '缩减副本数可能导致服务能力下降',
            'warning': '缩减副本可能导致服务响应变慢或失败',
            'suggestion': '建议在业务低峰期操作，并确保剩余副本足够处理流量',
            'confirmation_required': True
        },
        
        # 服务操作
        'delete_service': {
            'risk_level': RiskLevel.HIGH,
            'description': '删除 Service 会导致服务不可访问',
            'warning': '删除 Service 后，集群内外将无法通过 Service 访问后端 Pod',
            'suggestion': '请确认是否有其他方式访问服务',
            'confirmation_required': True
        },
        
        # 配置操作
        'delete_configmap': {
            'risk_level': RiskLevel.MEDIUM,
            'description': '删除 ConfigMap 可能导致应用配置丢失',
            'warning': 'ConfigMap 删除后，使用此配置的应用将使用默认配置或失败',
            'suggestion': '请确认应用是否正在使用此 ConfigMap',
            'confirmation_required': True
        },
        'delete_secret': {
            'risk_level': RiskLevel.HIGH,
            'description': '删除 Secret 会导致认证失败',
            'warning': 'Secret 包含敏感信息，删除后无法恢复',
            'suggestion': '请确认是否有备份或替代方案',
            'confirmation_required': True
        },
        
        # 网络操作
        'delete_ingress': {
            'risk_level': RiskLevel.HIGH,
            'description': '删除 Ingress 会导致外部访问中断',
            'warning': '通过 Ingress 配置的外部访问将失效',
            'suggestion': '请确认是否有其他入口',
            'confirmation_required': True
        },
        
        # 命名空间操作
        'delete_namespace': {
            'risk_level': RiskLevel.CRITICAL,
            'description': '删除命名空间会删除所有资源',
            'warning': '此操作将删除命名空间内的所有资源，不可恢复',
            'suggestion': '强烈建议不执行此操作',
            'confirmation_required': True
        }
    }
    
    # ============ 命令过滤 ============
    
    # 危险命令关键词
    DANGEROUS_KEYWORDS = [
        'rm -rf',
        'rm -rf /',
        'delete namespace',
        'drop database',
        'truncate table',
        'shutdown',
        'reboot',
        'init 0',
        'init 6',
        'kill -9',
        'dd if=',
        'mkfs',
        'fdisk',
        'parted',
    ]
    
    # kubectl 危险参数组合
    DANGEROUS_PARAM_COMBINATIONS = [
        (r'--all.*-f', '使用 --all -f 可能删除所有资源'),
        (r'--force.*delete', '强制删除可能导致资源残留'),
    ]
    
    # ============ 操作指引 ============
    
    # 常用操作指引
    OPERATION_GUIDES = {
        'get_pod': {
            'title': '查看 Pod 状态',
            'command': 'kubectl get pods -n <namespace>',
            'description': '查看指定命名空间下的所有 Pod',
            'tips': [
                '-n 指定命名空间，不指定则使用 default',
                '-o wide 显示更多信息',
                '-o yaml 查看完整 YAML 配置'
            ]
        },
        'describe_pod': {
            'title': '查看 Pod 详情',
            'command': 'kubectl describe pod <pod-name> -n <namespace>',
            'description': '查看 Pod 的详细状态和事件',
            'tips': [
                'Events 部分包含最近的事件和问题诊断信息',
                '可以查看 Pod 为何启动失败或被重启'
            ]
        },
        'logs': {
            'title': '查看 Pod 日志',
            'command': 'kubectl logs <pod-name> -n <namespace>',
            'description': '查看容器日志',
            'tips': [
                '加 -f 实时跟踪日志',
                '加 --previous 查看上次运行日志',
                '多容器时用 -c <container> 指定容器'
            ]
        },
        'exec': {
            'title': '进入容器调试',
            'command': 'kubectl exec -it <pod-name> -n <namespace> -- /bin/bash',
            'description': '进入容器内部进行调试',
            'tips': [
                '生产环境谨慎使用',
                '建议使用 kubectl debug 替代',
                '退出使用 exit'
            ]
        },
        'apply': {
            'title': '应用资源配置',
            'command': 'kubectl apply -f <file.yaml>',
            'description': '从 YAML 文件创建或更新资源',
            'tips': [
                '推荐使用 apply 而非 create，可保留已有配置',
                '使用 --dry-run=client 先预览',
                '使用 --dry-run=server 服务端验证'
            ]
        },
        'scale': {
            'title': '调整副本数',
            'command': 'kubectl scale deployment <name> --replicas=<num> -n <namespace>',
            'description': '调整 Deployment 的 Pod 副本数量',
            'tips': [
                '建议在业务低峰期操作',
                '可以配合 hpa 实现自动扩缩容'
            ]
        },
        'port_forward': {
            'title': '端口转发调试',
            'command': 'kubectl port-forward <pod-name> <local-port>:<pod-port> -n <namespace>',
            'description': '将本地端口转发到 Pod 端口',
            'tips': [
                '仅用于开发调试',
                '生产环境使用 Service 或 Ingress'
            ]
        }
    }
    
    # ============ 安全检查方法 ============
    
    @classmethod
    def check_operation_risk(cls, action: str, target: str = None, 
                           namespace: str = None, user_role: str = None) -> Dict:
        """
        检查操作风险
        
        Args:
            action: 操作类型
            target: 目标资源名
            namespace: 命名空间
            user_role: 用户角色
            
        Returns:
            风险检查结果字典
        """
        result = {
            'risk_level': RiskLevel.SAFE,
            'is_safe': True,
            'message': '',
            'warning': '',
            'suggestion': '',
            'confirmation_required': False,
            'can_execute': True,
            'operation_guide': None
        }
        
        # 检查是否为高风险操作
        if action in cls.HIGH_RISK_ACTIONS:
            risk_config = cls.HIGH_RISK_ACTIONS[action]
            result['risk_level'] = risk_config['risk_level']
            result['warning'] = risk_config.get('warning', '')
            result['suggestion'] = risk_config.get('suggestion', '')
            result['confirmation_required'] = risk_config.get('confirmation_required', False)
            result['is_safe'] = False
            
            # 权限检查
            if user_role == 'viewer':
                result['can_execute'] = False
                result['message'] = '您没有执行此操作的权限'
            elif user_role == 'operator' and risk_config['risk_level'] == RiskLevel.CRITICAL:
                result['can_execute'] = False
                result['message'] = '此操作仅限管理员执行'
        
        # 获取操作指引
        guide_key = action.replace('_', '_')
        if guide_key in cls.OPERATION_GUIDES:
            result['operation_guide'] = cls.OPERATION_GUIDES[guide_key]
        
        return result
    
    @classmethod
    def check_command_safety(cls, command: str) -> Tuple[bool, str]:
        """
        检查命令安全性
        
        Args:
command: 待检查的命令
            
        Returns:
            (是否安全, 错误信息)
        """
        if not command:
            return True, ''
        
        # 检查危险关键词
        for keyword in cls.DANGEROUS_KEYWORDS:
            if keyword in command.lower():
                return False, f'检测到危险命令: {keyword}'
        
        # 检查危险参数组合
        for pattern, message in cls.DANGEROUS_PARAM_COMBINATIONS:
            if re.search(pattern, command.lower()):
                return False, message
        
        return True, ''
    
    @classmethod
    def get_risk_warning_html(cls, risk_info: Dict) -> str:
        """生成风险警告 HTML"""
        if risk_info['is_safe']:
            return ''
        
        level_colors = {
            RiskLevel.LOW: '#6c757d',
            RiskLevel.MEDIUM: '#ffc107',
            RiskLevel.HIGH: '#fd7e14',
            RiskLevel.CRITICAL: '#dc3545'
        }
        
        color = level_colors.get(risk_info['risk_level'], '#6c757d')
        
        html = f'''
        <div class="alert alert-warning" role="alert" style="border-left: 4px solid {color};">
            <h5 class="alert-heading">
                <i class="bi bi-exclamation-triangle"></i> 
                风险提示: {risk_info['risk_level'].upper()}
            </h5>
            <p class="mb-1">{risk_info.get('warning', '')}</p>
            <hr>
            <p class="mb-0 small">
                <strong>建议:</strong> {risk_info.get('suggestion', '')}
            </p>
        </div>
        '''
        
        if risk_info.get('confirmation_required'):
            html += '''
            <div class="form-check mt-3">
                <input class="form-check-input" type="checkbox" id="confirmRisk">
                <label class="form-check-label" for="confirmRisk">
                    我已知悉风险，确认执行此操作
                </label>
            </div>
            '''
        
        return html
    
    @classmethod
    def get_operation_guide(cls, action: str) -> Optional[Dict]:
        """获取操作指引"""
        return cls.OPERATION_GUIDES.get(action)
    
    @classmethod
    def get_all_guides(cls) -> Dict:
        """获取所有操作指引"""
        return cls.OPERATION_GUIDES


class CommandFilter:
    """命令过滤器 - 防止命令注入"""
    
    # 允许的字符模式
    ALLOWED_PATTERN = re.compile(r'^[a-zA-Z0-9_\-./: =]+$')
    
    # 危险模式
    DANGEROUS_PATTERNS = [
        r';\s*rm\s+',
        r'&&\s*rm\s+',
        r'\|\s*rm\s+',
        r'`.*rm\s+',
        r'\$\(.*rm\s+',
        r'eval\s+',
        r'exec\s+.*-c',
    ]
    
    @classmethod
    def filter_command(cls, command: str) -> Tuple[bool, str]:
        """
        过滤危险命令
        
        Args:
            command: 待过滤的命令
            
        Returns:
            (是否通过, 错误信息)
        """
        if not command:
            return False, '命令不能为空'
        
        # 检查基本字符安全性
        if not cls.ALLOWED_PATTERN.match(command):
            return False, '命令包含不允许的字符'
        
        # 检查危险模式
        for pattern in cls.DANGEROUS_PATTERNS:
            if re.search(pattern, command, re.IGNORECASE):
                return False, '命令包含危险模式'
        
        # 检查长度
        if len(command) > 1000:
            return False, '命令长度超出限制'
        
        return True, ''
    
    @classmethod
    def sanitize_input(cls, user_input: str) -> str:
        """
        清理用户输入
        
        Args:
            user_input: 用户输入
            
        Returns:
            清理后的输入
        """
        if not user_input:
            return ''
        
        # 移除控制字符
        sanitized = re.sub(r'[\x00-\x1F\x7F]', '', user_input)
        
        # 移除常见注入模式
        injection_patterns = [
            r'[\n\r]',
            r';\s*',
            r'&&\s*',
            r'\|\s*',
            r'`',
            r'\$\(',
        ]
        
        for pattern in injection_patterns:
            sanitized = re.sub(pattern, '', sanitized)
        
        return sanitized.strip()
