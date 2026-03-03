import os
from functools import wraps

from flask import current_app, jsonify, request
from flask_login import current_user

from .audit import log_action


_OP_TO_FLAG = {
    'read': 'can_read',
    'write': 'can_write',
    'delete': 'can_delete',
}

DEFAULT_FORBIDDEN_PATHS = ('/etc', '/root', '/proc', '/sys')


def file_error(code, message, status=403, detail=''):
    return (
        jsonify(
            {
                'success': False,
                'error': {
                    'code': code,
                    'message': message,
                    'detail': detail or '',
                },
            }
        ),
        status,
    )


def resolve_absolute_real_path(raw_path, default_path='/'):
    text = (raw_path or '').strip()
    if not text:
        text = default_path
    absolute_path = os.path.abspath(text)
    return os.path.realpath(absolute_path)


def is_path_within_base(path, base_path):
    normalized_path = resolve_absolute_real_path(path)
    normalized_base = resolve_absolute_real_path(base_path)

    if normalized_path == normalized_base:
        return True

    base_prefix = normalized_base if normalized_base.endswith(os.path.sep) else normalized_base + os.path.sep
    return normalized_path.startswith(base_prefix)


def safe_path(raw_path, default_path=''):
    sandbox_root = resolve_absolute_real_path(current_app.config.get('FILE_BROWSER_ROOT', '/mnt/shared'))
    if not os.path.isdir(sandbox_root):
        raise ValueError(f'Sandbox root does not exist: {sandbox_root}')

    text = (raw_path or '').strip()
    if not text or text in {'/', '\\'}:
        if default_path:
            candidate = os.path.join(sandbox_root, str(default_path).lstrip('/\\'))
        else:
            candidate = sandbox_root
    elif os.path.isabs(text):
        candidate = text
    else:
        candidate = os.path.join(sandbox_root, text)

    normalized = resolve_absolute_real_path(candidate)
    if not is_path_within_base(normalized, sandbox_root):
        raise ValueError('Path is outside sandbox')

    for forbidden in DEFAULT_FORBIDDEN_PATHS:
        forbidden_real = resolve_absolute_real_path(forbidden)
        if is_path_within_base(normalized, forbidden_real):
            raise ValueError('Path is forbidden')

    return normalized


def _role_file_acls(user):
    active_roles = getattr(user, 'get_active_user_roles', lambda: [])()
    acls = []
    for binding in active_roles:
        role = getattr(binding, 'role', None)
        if not role:
            continue
        acls.extend(getattr(role, 'file_acls', []) or [])
    return acls


def allowed_base_paths(user, operation):
    flag = _OP_TO_FLAG.get(operation)
    if not flag:
        return []

    result = []
    for acl in _role_file_acls(user):
        if getattr(acl, flag, False):
            result.append(resolve_absolute_real_path(acl.base_path))
    return list(dict.fromkeys(result))


def has_acl_permission(user, path, operation):
    normalized_path = resolve_absolute_real_path(path)
    for base_path in allowed_base_paths(user, operation):
        if is_path_within_base(normalized_path, base_path):
            return True, normalized_path
    return False, normalized_path


def _response_status(response):
    if isinstance(response, tuple):
        if len(response) >= 2 and isinstance(response[1], int):
            return response[1]
        response = response[0]
    return getattr(response, 'status_code', 200)


def audit_file_operation(action, path_resolver, default_path='/'):
    def decorator(fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            try:
                raw_target = path_resolver() if callable(path_resolver) else ''
                target = resolve_absolute_real_path(raw_target, default_path=default_path)
            except Exception:
                target = resolve_absolute_real_path(default_path, default_path=default_path)

            user_id = getattr(current_user, 'id', None) if getattr(current_user, 'is_authenticated', False) else None

            try:
                response = fn(*args, **kwargs)
                status_code = _response_status(response)
                result = 'success' if status_code < 400 else 'failed'
                log_action(
                    user_id=user_id,
                    action=action,
                    target=target,
                    result=result,
                    detail=f'http_status={status_code}',
                    namespace=None,
                )
                return response
            except Exception as exc:
                log_action(
                    user_id=user_id,
                    action=action,
                    target=target,
                    result='failed',
                    detail=str(exc)[:500],
                    namespace=None,
                )
                raise

        return inner

    return decorator


def query_path_arg(name='path'):
    return request.args.get(name, '')


def body_path_arg(name='path'):
    payload = request.get_json(silent=True) or {}
    if name in payload:
        return payload.get(name) or ''
    return request.form.get(name, '')
