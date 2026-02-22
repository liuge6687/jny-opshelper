from flask import jsonify, render_template, request
from flask_login import current_user, login_required

from . import bp
from ...utils.alert_service import AlertService
from ...utils.metrics import get_metrics
from ...utils.monitor_service import get_alert_overview, get_recent_history, record_system_snapshot
from ...utils.security import role_required


@bp.route('/')
@login_required
def index():
    return render_template('monitor/metrics.html')


@bp.route('/api')
@login_required
def api_metrics():
    metrics = get_metrics()
    record_system_snapshot(metrics)
    return jsonify(metrics)


@bp.route('/api/history')
@login_required
def api_history():
    minutes = request.args.get('minutes', 60, type=int)
    limit = request.args.get('limit', 600, type=int)
    return jsonify({'points': get_recent_history(minutes=minutes, limit=limit)})


@bp.route('/api/alerts')
@login_required
def api_alerts():
    return jsonify(get_alert_overview())


@bp.route('/alerts/<int:alert_id>/ack', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def acknowledge_alert(alert_id):
    ok = AlertService.acknowledge_alert(alert_id, current_user.id)
    return jsonify({'ok': ok}), (200 if ok else 404)


@bp.route('/alerts/<int:alert_id>/resolve', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def resolve_alert(alert_id):
    ok = AlertService.resolve_alert(alert_id)
    return jsonify({'ok': ok}), (200 if ok else 404)
