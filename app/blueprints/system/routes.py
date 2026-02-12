from flask import render_template, flash
from flask_login import login_required
from . import bp
from ...utils.system_info import SystemInfoError, get_filesystem_layout, list_system_users


@bp.route('/filesystem')
@login_required
def filesystem():
    try:
        items = get_filesystem_layout()
    except SystemInfoError as exc:
        flash(str(exc), 'warning')
        items = []
    return render_template('system/filesystem.html', items=items)


@bp.route('/users')
@login_required
def users():
    try:
        items = list_system_users()
    except SystemInfoError as exc:
        flash(str(exc), 'warning')
        items = []
    return render_template('system/users.html', items=items)
