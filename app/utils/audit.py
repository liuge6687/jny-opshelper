from flask import request
from ..extensions import db
from ..models import AuditLog


def log_action(user_id, action, target, result, detail=''):
    ip = request.headers.get('X-Forwarded-For', request.remote_addr)
    entry = AuditLog(
        user_id=user_id,
        action=action,
        target=target,
        result=result,
        ip=ip,
        detail=detail,
    )
    db.session.add(entry)
    db.session.commit()
