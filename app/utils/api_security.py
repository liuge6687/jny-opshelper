# -*- coding: utf-8 -*-
"""
API 安全工具 - JWT 认证、Token 管理、请求验证
"""

import time
import jwt
import secrets
import hashlib
from typing import Dict, Optional, Tuple
from datetime import datetime, timezone, timedelta
from functools import wraps
from flask import request, jsonify, current_app, g
from flask_login import current_user


class JWTManager:
    """JWT 令牌管理器"""
    
    @staticmethod
    def create_access_token(user_id: int, username: str, role: str, 
                          permissions: list = None) -> str:
        """
        创建访问令牌
        
        Args:
            user_id: 用户 ID
            username: 用户名
            role: 角色
            permissions: 权限列表
            
        Returns:
            JWT 令牌字符串
        """
        now = datetime.now(timezone.utc)
        expires = now + timedelta(
            seconds=current_app.config.get('JWT_ACCESS_TOKEN_EXPIRES', 1800)
        )
        
        payload = {
            'sub': user_id,
            'username': username,
            'role': role,
            'permissions': permissions or [],
            'iat': now,
            'exp': expires,
            'type': 'access'
        }
        
        secret = current_app.config.get('JWT_SECRET_KEY', 'dev-secret')
        token = jwt.encode(payload, secret, algorithm='HS256')
        
        return token
    
    @staticmethod
    def create_refresh_token(user_id: int) -> str:
        """
        创建刷新令牌
        
        Args:
            user_id: 用户 ID
            
        Returns:
            刷新令牌字符串
        """
        now = datetime.now(timezone.utc)
        expires = now + timedelta(
            seconds=current_app.config.get('JWT_REFRESH_TOKEN_EXPIRES', 86400)
        )
        
        payload = {
            'sub': user_id,
            'iat': now,
            'exp': expires,
            'type': 'refresh',
            'nonce': secrets.token_hex(16)
        }
        
        secret = current_app.config.get('JWT_SECRET_KEY', 'dev-secret')
        token = jwt.encode(payload, secret, algorithm='HS256')
        
        return token
    
    @staticmethod
    def decode_token(token: str) -> Optional[Dict]:
        """
        解码令牌
        
        Args:
            token: JWT 令牌
            
        Returns:
            解码后的 payload 或 None
        """
        try:
            secret = current_app.config.get('JWT_SECRET_KEY', 'dev-secret')
            payload = jwt.decode(token, secret, algorithms=['HS256'])
            return payload
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None
    
    @staticmethod
    def verify_token(token: str) -> Tuple[bool, str, Dict]:
        """
        验证令牌
        
        Args:
            token: JWT 令牌
            
        Returns:
            (是否有效, 错误信息, payload)
        """
        payload = JWTManager.decode_token(token)
        
        if not payload:
            return False, '令牌无效或已过期', {}
        
        if payload.get('type') != 'access':
            return False, '令牌类型错误', {}
        
        return True, '', payload
    
    @staticmethod
    def refresh_access_token(refresh_token: str) -> Tuple[bool, str, Optional[str]]:
        """
        刷新访问令牌
        
        Args:
            refresh_token: 刷新令牌
            
        Returns:
            (是否成功, 错误信息, 新访问令牌)
        """
        try:
            secret = current_app.config.get('JWT_SECRET_KEY', 'dev-secret')
            payload = jwt.decode(refresh_token, secret, algorithms=['HS256'])
            
            if payload.get('type') != 'refresh':
                return False, '令牌类型错误', None
            
            # 这里应该从数据库获取用户信息
            # 简化处理，仅返回新令牌
            new_token = JWTManager.create_access_token(
                user_id=payload['sub'],
                username='user',
                role='viewer'
            )
            
            return True, '', new_token
            
        except jwt.ExpiredSignatureError:
            return False, '刷新令牌已过期', None
        except jwt.InvalidTokenError:
            return False, '无效的刷新令牌', None


def require_api_auth(f):
    """
    API 认证装饰器
    
    用于需要 JWT 认证的 API 端点
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        # 从 Header 获取令牌
        auth_header = request.headers.get('Authorization')
        
        if not auth_header:
            return jsonify({'error': '缺少认证信息', 'code': 'NO_AUTH'}), 401
        
        # 解析 Bearer token
        parts = auth_header.split()
        if len(parts) != 2 or parts[0].lower() != 'bearer':
            return jsonify({'error': '认证格式错误', 'code': 'INVALID_AUTH_FORMAT'}), 401
        
        token = parts[1]
        
        # 验证令牌
        valid, error_msg, payload = JWTManager.verify_token(token)
        
        if not valid:
            return jsonify({'error': error_msg, 'code': 'INVALID_TOKEN'}), 401
        
        # 将用户信息存入请求上下文
        g.current_user_id = payload.get('sub')
        g.current_username = payload.get('username')
        g.current_role = payload.get('role')
        g.current_permissions = payload.get('permissions', [])
        
        return f(*args, **kwargs)
    
    return decorated


def require_api_permission(*permissions):
    """
    API 权限检查装饰器
    
    Args:
        permissions: 需要的权限列表
    """
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            # 检查是否登录
            if not hasattr(g, 'current_user_id'):
                return jsonify({'error': '未认证', 'code': 'NOT_AUTHENTICATED'}), 401
            
            # 超级管理员跳过检查
            if g.current_role == 'admin':
                return f(*args, **kwargs)
            
            # 检查权限
            user_perms = g.current_permissions
            for perm in permissions:
                if perm in user_perms or '*' in user_perms:
                    return f(*args, **kwargs)
            
            return jsonify({
                'error': '权限不足',
                'code': 'INSUFFICIENT_PERMISSION',
                'required': list(permissions)
            }), 403
        
        return decorated
    return decorator


class RequestValidator:
    """请求验证器"""
    
    # 允许的 IP 范围
    ALLOWED_IPS = None  # 设置为 ['127.0.0.1', '10.0.0.0/8'] 等
    
    # 请求频率限制
    RATE_LIMIT = {
        'default': (100, 60),  # 60秒内最多100次
        'auth': (10, 60),      # 60秒内最多10次（登录相关）
        'write': (50, 60),     # 60秒内最多50次（写操作）
    }
    
    # 最近请求记录
    _request_cache = {}
    
    @classmethod
    def validate_ip(cls) -> Tuple[bool, str]:
        """验证 IP 地址"""
        if not cls.ALLOWED_IPS:
            return True, ''
        
        client_ip = request.remote_addr
        
        for allowed in cls.ALLOWED_IPS:
            if '/' in allowed:
                # CIDR 格式 - 简化处理
                return True, ''
            elif allowed == client_ip:
                return True, ''
        
        return False, 'IP 地址不在允许范围内'
    
    @classmethod
    def check_rate_limit(cls, endpoint: str = 'default') -> Tuple[bool, str]:
        """
        检查请求频率
        
        Args:
            endpoint: 端点类型
            
        Returns:
            (是否通过, 错误信息)
        """
        limit, window = cls.RATE_LIMIT.get(endpoint, cls.RATE_LIMIT['default'])
        client_ip = request.remote_addr
        key = f'{endpoint}:{client_ip}'
        
        now = time.time()
        
        # 清理过期记录
        if key in cls._request_cache:
            cls._request_cache[key] = [
                t for t in cls._request_cache[key] 
                if now - t < window
            ]
        else:
            cls._request_cache[key] = []
        
        # 检查是否超过限制
        if len(cls._request_cache[key]) >= limit:
            return False, f'请求过于频繁，请 {window} 秒后再试'
        
        # 记录本次请求
        cls._request_cache[key].append(now)
        
        return True, ''
    
    @classmethod
    def validate_request_size(cls, max_size: int = 1024 * 1024) -> Tuple[bool, str]:
        """
        验证请求大小
        
        Args:
            max_size: 最大大小（字节）
            
        Returns:
            (是否通过, 错误信息)
        """
        content_length = request.content_length
        
        if content_length and content_length > max_size:
            return False, f'请求体过大，最大允许 {max_size / 1024}KB'
        
        return True, ''
    
    @classmethod
    def sanitize_headers(cls) -> Dict:
        """
        清理请求头
        
        Returns:
            安全的请求头字典
        """
        safe_headers = {}
        allowed_headers = {
            'Content-Type',
            'Authorization',
            'Accept',
            'Accept-Language',
            'User-Agent',
            'X-Requested-With',
            'X-Forwarded-For',
            'X-Real-IP'
        }
        
        for header, value in request.headers:
            if header in allowed_headers:
                safe_headers[header] = value
        
        return safe_headers


def generate_api_signature(secret: str, timestamp: int, method: str, 
                         path: str, body: str = '') -> str:
    """
    生成 API 签名
    
    Args:
        secret: 密钥
        timestamp: 时间戳
        method: HTTP 方法
        path: 请求路径
        body: 请求体
        
    Returns:
        签名字符串
    """
    message = f'{timestamp}{method}{path}{body}'
    signature = hashlib.hmac_sha256(
        message.encode('utf-8'),
        secret.encode('utf-8')
    ).hexdigest()
    return signature


def verify_api_signature(secret: str, signature: str, timestamp: int,
                        method: str, path: str, body: str = '',
                        validity: int = 300) -> bool:
    """
    验证 API 签名
    
    Args:
        secret: 密钥
        signature: 待验证签名
        timestamp: 时间戳
        method: HTTP 方法
        path: 请求路径
        body: 请求体
        validity: 签名有效期（秒）
        
    Returns:
        是否有效
    """
    # 检查时间戳是否在有效期内
    now = int(time.time())
    if abs(now - timestamp) > validity:
        return False
    
    # 验证签名
    expected = generate_api_signature(secret, timestamp, method, path, body)
    return secrets.compare_digest(signature, expected)
