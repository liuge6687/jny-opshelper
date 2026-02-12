from flask import render_template
from flask_login import login_required
from . import bp
from ...models import AuditLog
from ...utils.security import role_required


@bp.route('/')
@login_required
@role_required('admin')
def index():
    logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(200).all()
    return render_template('audit/logs.html', logs=logs)
