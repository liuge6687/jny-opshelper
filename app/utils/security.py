from functools import wraps

from flask import abort, jsonify, request
from flask_login import current_user
from werkzeug.security import check_password_hash, generate_password_hash


def hash_password(password: str) -> str:
    return generate_password_hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return check_password_hash(password_hash, password)


def _expects_json_response() -> bool:
    if request.path.startswith('/terminal/exec'):
        return True
    if request.path.startswith('/files/'):
        return True
    if request.path.startswith('/jobs/'):
        return True
    if request.path.startswith('/metrics/'):
        return True
    if request.path.startswith('/audit/api/'):
        return True
    if request.is_json:
        return True
    return request.accept_mimetypes.best == 'application/json'


def _current_role_name() -> str:
    role = getattr(current_user, 'role', None)
    if isinstance(role, str):
        return role
    if role is None:
        return getattr(current_user, 'role_name', '') or ''
    return getattr(role, 'name', '') or ''


def _extract_namespace(namespace_arg='ns'):
    if not namespace_arg:
        return ''

    if request.view_args and namespace_arg in request.view_args:
        return (request.view_args.get(namespace_arg) or '').strip()

    value = (request.args.get(namespace_arg) or '').strip()
    if value:
        return value

    value = (request.form.get(namespace_arg) or '').strip()
    if value:
        return value

    payload = request.get_json(silent=True) or {}
    return (payload.get(namespace_arg) or '').strip()


def _rbac_error(code, message, status, details=None):
    if _expects_json_response():
        error_payload = {
            'code': code,
            'message': message,
            'detail': '',
        }
        if details is not None:
            error_payload['detail'] = details if isinstance(details, str) else str(details)
            error_payload['details'] = details
        return (
            jsonify(
                {
                    'success': False,
                    'error': error_payload,
                }
            ),
            status,
        )
    abort(status)


def _audit_rbac_decision(required_permissions, namespace, allowed, reason):
    try:
        from .audit import log_action

        user_id = getattr(current_user, 'id', None) if getattr(current_user, 'is_authenticated', False) else None
        permission_point = ','.join(required_permissions)
        result = 'success' if allowed else 'failed'
        detail = f'allowed={allowed}; reason={reason}'
        log_action(
            user_id=user_id,
            action='rbac.check',
            target=permission_point,
            result=result,
            detail=detail,
            namespace=namespace or None,
        )
    except Exception:
        # Authorization must not fail because audit write failed.
        return


def rbac_required(
    *permission_codes,
    namespace_arg='ns',
    denied_code='RBAC_FORBIDDEN',
    denied_message='Insufficient RBAC permission.',
    namespace_denied_code='RBAC_NAMESPACE_DENIED',
    namespace_denied_message=None,
    include_error_details=True,
):
    required = [code.strip() for code in permission_codes if (code or '').strip()]
    if not required:
        raise ValueError('rbac_required requires at least one permission code.')

    def wrapper(fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            if not current_user.is_authenticated:
                _audit_rbac_decision(required, namespace='', allowed=False, reason='AUTH_UNAUTHORIZED')
                return _rbac_error('AUTH_UNAUTHORIZED', 'Authentication required.', 401)

            if all(code == 'file.read' for code in required):
                _audit_rbac_decision(required, namespace='', allowed=True, reason='AUTH_ONLY_FILE_READ')
                return fn(*args, **kwargs)

            namespace = _extract_namespace(namespace_arg=namespace_arg)
            has_permission = any(
                getattr(current_user, 'has_rbac_permission', lambda *_v, **_k: False)(code, namespace=namespace)
                for code in required
            )
            if has_permission:
                _audit_rbac_decision(required, namespace=namespace, allowed=True, reason='RBAC_ALLOWED')
                return fn(*args, **kwargs)

            has_any_permission = any(
                getattr(current_user, 'has_rbac_permission', lambda *_v, **_k: False)(code)
                for code in required
            )

            if namespace and has_any_permission and not getattr(
                current_user, 'can_access_namespace', lambda _ns: False
            )(namespace):
                _audit_rbac_decision(required, namespace=namespace, allowed=False, reason='RBAC_NAMESPACE_DENIED')
                return _rbac_error(
                    namespace_denied_code,
                    namespace_denied_message or f'Namespace access denied: {namespace}',
                    403,
                    (
                        {
                            'required_permissions': required,
                            'namespace': namespace,
                        }
                        if include_error_details
                        else None
                    ),
                )

            _audit_rbac_decision(required, namespace=namespace, allowed=False, reason='RBAC_FORBIDDEN')
            return _rbac_error(
                denied_code,
                denied_message,
                403,
                (
                    {
                        'required_permissions': required,
                        'namespace': namespace or None,
                    }
                    if include_error_details
                    else None
                ),
            )

        return inner

    return wrapper


def role_required(*roles):
    allowed = {r.lower() for r in roles}

    def wrapper(fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            if not current_user.is_authenticated:
                if _expects_json_response():
                    return jsonify({'error': 'unauthorized'}), 401
                abort(401)

            role_name = _current_role_name().lower()
            if role_name not in allowed:
                if _expects_json_response():
                    return jsonify({'error': 'forbidden'}), 403
                abort(403)
            return fn(*args, **kwargs)

        return inner

    return wrapper


def permission_required(permission: str):
    def wrapper(fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            if not current_user.is_authenticated:
                if _expects_json_response():
                    return jsonify({'error': 'unauthorized'}), 401
                abort(401)

            if not getattr(current_user, 'has_permission', lambda _p: False)(permission):
                if _expects_json_response():
                    return jsonify({'error': 'forbidden', 'permission': permission}), 403
                abort(403)

            return fn(*args, **kwargs)

        return inner

    return wrapper
