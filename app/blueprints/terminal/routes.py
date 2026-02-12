from flask import render_template, request, jsonify
from flask_login import login_required, current_user
from . import bp
from ...utils.terminal import run_command
from ...utils.security import role_required
from ...utils.audit import log_action


@bp.route('/')
@login_required
@role_required('operator', 'admin')
def index():
    return render_template('terminal/console.html')


@bp.route('/exec', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def exec_command():
    payload = request.get_json() or {}
    cmd = (payload.get('command') or '').strip()
    result = run_command(cmd)
    log_action(current_user.id, 'terminal.exec', cmd, 'ok' if result['ok'] else 'fail', result['output'][:500])
    return jsonify(result)
