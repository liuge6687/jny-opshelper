from flask import render_template, jsonify
from flask_login import login_required
from . import bp
from ...utils.metrics import get_metrics


@bp.route('/')
@login_required
def index():
    return render_template('monitor/metrics.html')


@bp.route('/api')
@login_required
def api_metrics():
    return jsonify(get_metrics())
