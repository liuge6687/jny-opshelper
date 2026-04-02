from flask import render_template
from flask_login import current_user, login_required

from ...models import Alert, Host, JobRun, NotificationChannel
from . import bp


@bp.route('/')
@login_required
def index():
    role_labels = {
        'admin': '管理员',
        'operator': '运维',
        'viewer': '只读',
    }
    stats = {
        'total_hosts': Host.query.count(),
        'active_hosts': Host.query.filter_by(is_active=True).count(),
        'online_hosts': Host.query.filter_by(is_active=True, status='online').count(),
        'offline_hosts': Host.query.filter_by(is_active=True, status='offline').count(),
        'job_runs': JobRun.query.count(),
        'firing_alerts': Alert.query.filter(Alert.status.in_(['firing', 'acknowledged'])).count(),
        'enabled_channels': NotificationChannel.query.filter_by(enabled=True).count(),
    }
    recent_hosts = Host.query.order_by(Host.updated_at.desc()).limit(6).all()
    recent_job_runs = JobRun.query.order_by(JobRun.created_at.desc()).limit(6).all()
    recent_alerts = Alert.query.order_by(Alert.fired_at.desc()).limit(6).all()
    return render_template(
        'dashboard/index.html',
        stats=stats,
        recent_hosts=recent_hosts,
        recent_job_runs=recent_job_runs,
        recent_alerts=recent_alerts,
        role_label=role_labels.get(current_user.role, current_user.role),
    )
