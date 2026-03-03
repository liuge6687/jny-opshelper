from flask import jsonify, request

from . import bp
from ...utils.request_metrics import summarize_request_metrics
from ...utils.security import role_required


@bp.route('/summary')
@role_required('admin')
def summary():
    window_minutes = max(1, min(request.args.get('minutes', 60, type=int) or 60, 24 * 60))
    top_n = max(1, min(request.args.get('top', 10, type=int) or 10, 50))
    return jsonify({'success': True, 'data': summarize_request_metrics(window_minutes=window_minutes, top_n=top_n)})
