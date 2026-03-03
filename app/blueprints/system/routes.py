from flask import jsonify, render_template, flash
from flask_login import login_required
from . import bp
from ...utils.system_info import SystemInfoError, get_directory_health_snapshot, list_system_users


@bp.route('/filesystem')
@login_required
def filesystem():
    return render_template('system/filesystem.html')


@bp.route('/filesystem/health')
@login_required
def filesystem_health():
    try:
        payload = get_directory_health_snapshot()
        return jsonify(payload)
    except SystemInfoError as exc:
        return jsonify({'generated_at': None, 'directories': [], 'error': str(exc)}), 500


@bp.route('/users')
@login_required
def users():
    try:
        items = list_system_users()
    except SystemInfoError as exc:
        flash(str(exc), 'warning')
        items = []
    return render_template('system/users.html', items=items)
