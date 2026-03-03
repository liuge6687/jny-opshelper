import os
from datetime import datetime, timezone

from flask import current_app, jsonify, request, send_file
from flask_login import current_user

from . import bp
from ...utils.file_acl import (
    audit_file_operation,
    body_path_arg,
    file_error,
    has_acl_permission,
    query_path_arg,
    safe_path,
)
from ...utils.security import rbac_required


_DENIED_CODE = 'FILE_PERMISSION_DENIED'
_DENIED_MESSAGE = 'No permission'
_TEXT_PREVIEW_MIME = {
    '.txt': 'text/plain; charset=utf-8',
    '.log': 'text/plain; charset=utf-8',
    '.md': 'text/plain; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
}
_BINARY_PREVIEW_MIME = {
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.pdf': 'application/pdf',
}


def _permission_denied(detail=''):
    return file_error(_DENIED_CODE, _DENIED_MESSAGE, 403, detail)


def _forbidden_by_rbac():
    return {
        'denied_code': _DENIED_CODE,
        'denied_message': _DENIED_MESSAGE,
        'namespace_denied_code': _DENIED_CODE,
        'namespace_denied_message': _DENIED_MESSAGE,
        'include_error_details': False,
    }


def _authorize_path(raw_path, operation):
    try:
        resolved_path = safe_path(raw_path, default_path='')
    except ValueError:
        return _permission_denied(), None

    if operation == 'read':
        return None, resolved_path

    allowed, _ = has_acl_permission(current_user, resolved_path, operation)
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
    raw_path = request.args.get('path', '')
    denied_response, resolved_path = _authorize_path(raw_path, 'read')
    if denied_response:
        return denied_response

    if not os.path.exists(resolved_path) or not os.path.isdir(resolved_path):
        return file_error('FILE_NOT_FOUND', 'Path not found or not a directory', 404)

    items = []
    try:
        with os.scandir(resolved_path) as entries:
            for entry in entries:
                try:
                    entry_real_path = safe_path(entry.path)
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
                except (OSError, ValueError):
                    continue
    except OSError as exc:
        return file_error('FILE_LIST_FAILED', 'Unable to list directory', 400, str(exc))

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
        return file_error('FILE_READ_FAILED', 'Unable to read file', 400, str(exc))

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


@bp.route('/download')
@audit_file_operation('file.download', query_path_arg)
@rbac_required('file.read', **_forbidden_by_rbac())
def download_file():
    raw_path = request.args.get('path', '')
    denied_response, resolved_path = _authorize_path(raw_path, 'read')
    if denied_response:
        return denied_response

    if not os.path.exists(resolved_path) or not os.path.isfile(resolved_path):
        return file_error('FILE_NOT_FOUND', 'Path not found or not a file', 404)

    try:
        return send_file(
            resolved_path,
            as_attachment=True,
            download_name=os.path.basename(resolved_path),
        )
    except OSError as exc:
        return file_error('FILE_READ_FAILED', 'Unable to download file', 400, str(exc))


@bp.route('/preview')
@audit_file_operation('file.preview', query_path_arg)
@rbac_required('file.read', **_forbidden_by_rbac())
def preview_file():
    raw_path = request.args.get('path', '')
    denied_response, resolved_path = _authorize_path(raw_path, 'read')
    if denied_response:
        return denied_response

    if not os.path.exists(resolved_path) or not os.path.isfile(resolved_path):
        return file_error('FILE_NOT_FOUND', 'Path not found or not a file', 404)

    extension = os.path.splitext(resolved_path)[1].lower()
    if extension in _TEXT_PREVIEW_MIME:
        max_bytes = int(
            current_app.config.get(
                'FILE_PREVIEW_MAX_BYTES',
                current_app.config.get('FILE_READ_MAX_BYTES', 1024 * 1024),
            )
        )
        file_size = os.path.getsize(resolved_path)
        if file_size > max_bytes:
            return file_error('FILE_TOO_LARGE', f'File size exceeds {max_bytes} bytes limit', 413)
        try:
            with open(resolved_path, 'r', encoding='utf-8', errors='replace') as file_obj:
                content = file_obj.read()
        except OSError as exc:
            return file_error('FILE_READ_FAILED', 'Unable to preview file', 400, str(exc))
        return current_app.response_class(content, content_type=_TEXT_PREVIEW_MIME[extension])

    if extension in _BINARY_PREVIEW_MIME:
        try:
            response = send_file(
                resolved_path,
                mimetype=_BINARY_PREVIEW_MIME[extension],
                as_attachment=False,
                download_name=os.path.basename(resolved_path),
            )
        except OSError as exc:
            return file_error('FILE_READ_FAILED', 'Unable to preview file', 400, str(exc))
        if extension == '.pdf':
            response.headers['Content-Disposition'] = f'inline; filename="{os.path.basename(resolved_path)}"'
        return response

    return file_error('FILE_PREVIEW_UNSUPPORTED', 'Preview is not supported for this file type', 415)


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
        return file_error('FILE_WRITE_FAILED', 'Unable to write file', 400, str(exc))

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

    max_bytes = int(current_app.config.get('FILE_UPLOAD_MAX_BYTES', 10 * 1024 * 1024))
    data = file_obj.stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        return file_error('FILE_TOO_LARGE', f'File size exceeds {max_bytes} bytes limit', 413)

    try:
        with open(resolved_path, 'wb') as target:
            target.write(data)
    except OSError as exc:
        return file_error('FILE_WRITE_FAILED', 'Unable to upload file', 400, str(exc))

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
        return file_error('FILE_DELETE_FAILED', 'Unable to delete path', 400, str(exc))

    return jsonify({'success': True, 'data': {'path': resolved_path}})
