from functools import wraps
from flask import abort, jsonify, request
from flask_login import current_user
from werkzeug.security import generate_password_hash, check_password_hash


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


def role_required(*roles):
    def wrapper(fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            if not current_user.is_authenticated:
                if _expects_json_response():
                    return jsonify({'error': 'unauthorized'}), 401
                abort(401)
            if current_user.role not in roles:
                if _expects_json_response():
                    return jsonify({'error': 'forbidden'}), 403
                abort(403)
            return fn(*args, **kwargs)

        return inner

    return wrapper
