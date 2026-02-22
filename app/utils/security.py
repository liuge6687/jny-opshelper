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
