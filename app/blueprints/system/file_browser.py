import os
from datetime import datetime

from flask import current_app, flash, render_template, request
from flask_login import current_user, login_required

from . import bp
from ...utils.file_acl import audit_file_operation, safe_path
from ...utils.security import rbac_required


class FileBrowserError(RuntimeError):
    pass


def _relative_path(root_dir, target_path):
    rel_path = os.path.relpath(target_path, root_dir)
    if rel_path in {'.', ''}:
        return ''
    return rel_path.replace('\\', '/')


def _normalize_subpath(subpath):
    return (subpath or '').strip('/\\')


def _get_file_info(root_dir, file_path):
    try:
        stat = os.stat(file_path)
    except OSError:
        return None

    is_dir = os.path.isdir(file_path)
    return {
        'name': os.path.basename(file_path),
        'is_dir': is_dir,
        'size': 0 if is_dir else stat.st_size,
        'modified': datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
        'path': file_path,
        'relative_path': _relative_path(root_dir, file_path),
    }


def list_directory(subpath=''):
    root_dir = safe_path('', default_path='')
    normalized_subpath = _normalize_subpath(subpath)
    current_dir = safe_path(normalized_subpath, default_path='')

    if not os.path.isdir(current_dir):
        raise FileBrowserError(f'Directory not found: {current_dir}')

    items = []
    try:
        with os.scandir(current_dir) as entries:
            for entry in entries:
                if entry.name.startswith('.'):
                    continue
                try:
                    entry_path = safe_path(entry.path, default_path='')
                except ValueError:
                    continue
                info = _get_file_info(root_dir, entry_path)
                if info:
                    items.append(info)
    except OSError as exc:
        raise FileBrowserError(f'Failed to read directory: {exc}') from exc

    items.sort(key=lambda item: (not item['is_dir'], item['name'].lower()))
    return root_dir, current_dir, items


def get_breadcrumbs(relative_path):
    parts = relative_path.split('/') if relative_path else []
    breadcrumbs = [{'name': 'Root', 'path': ''}]

    current = ''
    for part in parts:
        current = f'{current}/{part}' if current else part
        breadcrumbs.append({'name': part, 'path': current})

    return breadcrumbs


def format_size(size_bytes):
    if size_bytes == 0:
        return '-'

    units = ['B', 'KB', 'MB', 'GB', 'TB']
    unit_index = 0
    size = float(size_bytes)
    while size >= 1024 and unit_index < len(units) - 1:
        size /= 1024
        unit_index += 1

    if unit_index == 0:
        return f'{int(size)} {units[unit_index]}'
    return f'{size:.2f} {units[unit_index]}'


def _file_browser_audit_target():
    subpath = ''
    if request.view_args:
        subpath = request.view_args.get('subpath', '') or ''
    return safe_path(_normalize_subpath(subpath), default_path='')


@bp.route('/file-browser')
@bp.route('/file-browser/<path:subpath>')
@login_required
@audit_file_operation('file.list', _file_browser_audit_target)
@rbac_required(
    'file.read',
    denied_code='FILE_PERMISSION_DENIED',
    denied_message='No permission',
    include_error_details=False,
)
def file_browser(subpath=''):
    can_write = getattr(current_user, 'has_rbac_permission', lambda *_a, **_k: False)('file.write')
    can_delete = getattr(current_user, 'has_rbac_permission', lambda *_a, **_k: False)('file.delete')

    try:
        root_dir, current_dir, items = list_directory(subpath)
        current_path = _relative_path(root_dir, current_dir)
        breadcrumbs = get_breadcrumbs(current_path)
        parent_path = os.path.dirname(current_path).replace('\\', '/') if current_path else ''
        root_name = os.path.basename(root_dir.rstrip('/\\')) or root_dir
    except (FileBrowserError, ValueError) as exc:
        flash(str(exc), 'danger')
        root_dir = current_app.config.get('FILE_BROWSER_ROOT', '/mnt/shared')
        current_dir = root_dir
        current_path = ''
        parent_path = ''
        items = []
        breadcrumbs = [{'name': 'Root', 'path': ''}]
        root_name = os.path.basename(str(root_dir).rstrip('/\\')) or str(root_dir)

    return render_template(
        'system/file_browser.html',
        items=items,
        breadcrumbs=breadcrumbs,
        current_path=current_path,
        current_abs_path=current_dir,
        parent_path=parent_path,
        root_name=root_name,
        can_write=can_write,
        can_delete=can_delete,
        format_size=format_size,
    )
