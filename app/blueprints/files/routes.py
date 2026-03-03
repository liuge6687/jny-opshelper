import os
from datetime import datetime, timezone

from flask import current_app, jsonify, request
from flask_login import current_user

from . import bp
from ...utils.file_acl import (
    allowed_base_paths,
    audit_file_operation,
    body_path_arg,
    file_error,
    has_acl_permission,
    is_path_within_base,
    query_path_arg,
)
from ...utils.security import rbac_required


_DENIED_CODE = 'FILE_PERMISSION_DENIED'
_DENIED_MESSAGE = 'No permission to access this path'


def _permission_denied():
    return file_error(_DENIED_CODE, _DENIED_MESSAGE, 403)


def _forbidden_by_rbac():
    return {
        'denied_code': _DENIED_CODE,
        'denied_message': _DENIED_MESSAGE,
        'namespace_denied_code': _DENIED_CODE,
        'namespace_denied_message': _DENIED_MESSAGE,
        'include_error_details': False,
    }


def _authorize_path(raw_path, operation):
    allowed, resolved_path = has_acl_permission(current_user, raw_path, operation)
    if not allowed:
        return _permission_denied(), None
    return None, resolved_path


def _upload_target():
    base_path = request.form.get('path', '')
    file_obj = request.files.get('file')
    filename = os.path.basename(getattr(file_obj, 'filename', '') or '')
    if not filename:
        return base_path
    return os.path.join(base_path or '/', filename)


@bp.route('/list')
@audit_file_operation('file.list', query_path_arg)
@rbac_required('file.read', **_forbidden_by_rbac())
def list_files():
    raw_path = request.args.get('path', '/')
    denied_response, resolved_path = _authorize_path(raw_path, 'read')
    if denied_response:
        return denied_response

    if not os.path.exists(resolved_path) or not os.path.isdir(resolved_path):
        return file_error('FILE_NOT_FOUND', 'Path not found or not a directory', 404)

    readable_bases = allowed_base_paths(current_user, 'read')
    items = []
    try:
        with os.scandir(resolved_path) as entries:
            for entry in entries:
                try:
                    entry_real_path = os.path.realpath(entry.path)
                    if not any(is_path_within_base(entry_real_path, base_path) for base_path in readable_bases):
                        continue

                    is_dir = entry.is_dir(follow_symlinks=False)
                    stat_result = entry.stat(follow_symlinks=False)
                    items.append(
                        {
                            'name': entry.name,
                            'path': entry_real_path,
                            'is_dir': is_dir,
                            'size': 0 if is_dir else stat_result.st_size,
                            'modified_at': datetime.fromtimestamp(stat_result.st_mtime, tz=timezone.utc).isoformat(),
                        }
                    )
                except OSError:
                    continue
    except OSError as exc:
        return file_error('FILE_LIST_FAILED', f'Unable to list directory: {exc}', 400)

    items.sort(key=lambda item: (not item['is_dir'], item['name'].lower()))
    return jsonify({'success': True, 'data': {'path': resolved_path, 'items': items}})


@bp.route('/read')
@audit_file_operation('file.read', query_path_arg)
@rbac_required('file.read', **_forbidden_by_rbac())
def read_file():
    raw_path = request.args.get('path', '')
    denied_response, resolved_path = _authorize_path(raw_path, 'read')
    if denied_response:
        return denied_response

    if not os.path.exists(resolved_path) or not os.path.isfile(resolved_path):
        return file_error('FILE_NOT_FOUND', 'Path not found or not a file', 404)

    max_bytes = int(current_app.config.get('FILE_READ_MAX_BYTES', 1024 * 1024))
    file_size = os.path.getsize(resolved_path)
    if file_size > max_bytes:
        return file_error('FILE_TOO_LARGE', f'File size exceeds {max_bytes} bytes limit', 413)

    try:
        with open(resolved_path, 'r', encoding='utf-8', errors='replace') as file_obj:
            content = file_obj.read()
    except OSError as exc:
        return file_error('FILE_READ_FAILED', f'Unable to read file: {exc}', 400)

    return jsonify(
        {
            'success': True,
            'data': {
                'path': resolved_path,
                'size': file_size,
                'content': content,
            },
        }
    )


@bp.route('/write', methods=['POST'])
@audit_file_operation('file.write', body_path_arg)
@rbac_required('file.write', **_forbidden_by_rbac())
def write_file():
    payload = request.get_json(silent=True) or {}
    raw_path = (payload.get('path') or request.form.get('path') or '').strip()
    if not raw_path:
        return file_error('FILE_INVALID_REQUEST', 'Path is required', 400)

    content = payload.get('content')
    if content is None:
        content = request.form.get('content', '')
    content = str(content)

    denied_response, resolved_path = _authorize_path(raw_path, 'write')
    if denied_response:
        return denied_response

    parent_dir = os.path.dirname(resolved_path)
    if not parent_dir or not os.path.isdir(parent_dir):
        return file_error('FILE_NOT_FOUND', 'Parent directory does not exist', 404)

    if os.path.isdir(resolved_path):
        return file_error('FILE_INVALID_REQUEST', 'Target path is a directory', 400)

    try:
        with open(resolved_path, 'w', encoding='utf-8') as file_obj:
            file_obj.write(content)
    except OSError as exc:
        return file_error('FILE_WRITE_FAILED', f'Unable to write file: {exc}', 400)

    return jsonify({'success': True, 'data': {'path': resolved_path, 'bytes_written': len(content.encode("utf-8"))}})


@bp.route('/upload', methods=['POST'])
@audit_file_operation('file.upload', _upload_target)
@rbac_required('file.write', **_forbidden_by_rbac())
def upload_file():
    file_obj = request.files.get('file')
    if file_obj is None or not (file_obj.filename or '').strip():
        return file_error('FILE_INVALID_REQUEST', 'Upload file is required', 400)

    base_path = request.form.get('path', '/')
    filename = os.path.basename(file_obj.filename)
    raw_target = os.path.join(base_path or '/', filename)

    denied_response, resolved_path = _authorize_path(raw_target, 'write')
    if denied_response:
        return denied_response

    parent_dir = os.path.dirname(resolved_path)
    if not parent_dir or not os.path.isdir(parent_dir):
        return file_error('FILE_NOT_FOUND', 'Target directory does not exist', 404)

    try:
        with open(resolved_path, 'wb') as target:
            data = file_obj.stream.read()
            target.write(data)
    except OSError as exc:
        return file_error('FILE_WRITE_FAILED', f'Unable to upload file: {exc}', 400)

    return jsonify({'success': True, 'data': {'path': resolved_path, 'bytes_written': len(data)}})


@bp.route('/delete', methods=['DELETE'])
@audit_file_operation('file.delete', query_path_arg)
@rbac_required('file.delete', **_forbidden_by_rbac())
def delete_file():
    raw_path = request.args.get('path', '')
    if not raw_path.strip():
        return file_error('FILE_INVALID_REQUEST', 'Path is required', 400)

    denied_response, resolved_path = _authorize_path(raw_path, 'delete')
    if denied_response:
        return denied_response

    if not os.path.exists(resolved_path):
        return file_error('FILE_NOT_FOUND', 'Path not found', 404)

    try:
        if os.path.isdir(resolved_path) and not os.path.islink(resolved_path):
            os.rmdir(resolved_path)
        else:
            os.remove(resolved_path)
    except OSError as exc:
        return file_error('FILE_DELETE_FAILED', f'Unable to delete path: {exc}', 400)

    return jsonify({'success': True, 'data': {'path': resolved_path}})
