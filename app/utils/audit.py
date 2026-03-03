from flask import request
from flask_login import current_user

from ..extensions import db
from ..models import AuditLog


def _category_from_action(action: str) -> str:
    if not action:
        return 'system'
    return action.split('.', 1)[0]


def log_action(user_id, action, target, result, detail='', namespace=None):
    ip = request.headers.get('X-Forwarded-For', request.remote_addr)
    username = getattr(current_user, 'username', None) if getattr(current_user, 'is_authenticated', False) else None

    entry = AuditLog(
        user_id=user_id,
        username=username,
        action=action,
        action_category=_category_from_action(action),
        target=target,
        namespace=namespace,
        result=result,
        result_detail=detail,
        ip=ip,
        user_agent=request.user_agent.string if request.user_agent else None,
    )
    db.session.add(entry)
    db.session.commit()
