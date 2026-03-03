import os
from datetime import datetime
from flask import render_template, flash, current_app, abort, request
from flask_login import current_user, login_required
from . import bp
from ...utils.system_info import SystemInfoError
from ...utils.file_acl import audit_file_operation, has_acl_permission
from ...utils.security import rbac_required


class FileBrowserError(RuntimeError):
    """文件浏览器错误"""
    pass


def _is_path_within_base(path, base_path):
    real_path = os.path.realpath(path)
    real_base = os.path.realpath(base_path)
    if real_path == real_base:
        return True
    base_prefix = real_base if real_base.endswith(os.path.sep) else real_base + os.path.sep
    return real_path.startswith(base_prefix)


def _validate_path(requested_path):
    """
    安全校验函数 - 防止路径穿越攻击
    
    安全校验逻辑：
    1. 获取配置的根目录（FILE_BROWSER_ROOT）
    2. 使用 os.path.realpath 解析用户请求的路径
       - realpath 会解析所有符号链接
       - realpath 会解析 .. 和 . 路径
    3. 检查解析后的路径是否以根目录开头
    4. 如果不在允许范围内，抛出异常
    
    这种方法可以防止：
    - ../ 路径穿越攻击
    - 符号链接逃逸
    - 各种路径绕过尝试
    """
    root_dir = current_app.config.get('FILE_BROWSER_ROOT', '/mnt/shared')
    
    # 确保根目录是绝对路径
    root_dir = os.path.abspath(root_dir)
    
    if not os.path.isdir(root_dir):
        raise FileBrowserError(f'配置的根目录不存在: {root_dir}')
    
    # 如果没有指定路径，默认使用根目录
    if not requested_path:
        return root_dir
    
    # 拼接完整路径
    full_path = os.path.join(root_dir, requested_path)
    
    # 使用 realpath 解析路径（关键安全步骤）
    # realpath 会解析 ..、. 和符号链接
    real_path = os.path.realpath(full_path)
    
    # 检查解析后的路径是否在允许的根目录内
    if not _is_path_within_base(real_path, root_dir):
        raise FileBrowserError('禁止访问根目录之外的路径')

    acl_allowed, _ = has_acl_permission(current_user, real_path, 'read')
    if not acl_allowed:
        raise FileBrowserError('No permission to access this path')

    return real_path


def _get_file_info(file_path):
    """
    获取文件/目录信息
    """
    try:
        stat = os.stat(file_path)
        is_dir = os.path.isdir(file_path)
        
        return {
            'name': os.path.basename(file_path),
            'is_dir': is_dir,
            'size': stat.st_size if not is_dir else 0,
            'modified': datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
            'path': file_path,
        }
    except (OSError, PermissionError) as e:
        return None


def list_directory(relative_path=''):
    """
    列出目录内容
    
    Args:
        relative_path: 相对于根目录的路径
        
    Returns:
        文件/目录信息列表
    """
    # 安全校验
    abs_path = _validate_path(relative_path)
    
    if not os.path.isdir(abs_path):
        raise FileBrowserError(f'目录不存在: {abs_path}')
    
    items = []
    
    try:
        entries = os.listdir(abs_path)
    except PermissionError:
        raise FileBrowserError('权限不足，无法读取目录')
    
    for entry in entries:
        # 跳过隐藏文件（可选）
        if entry.startswith('.'):
            continue
            
        entry_path = os.path.join(abs_path, entry)
        acl_allowed, _ = has_acl_permission(current_user, entry_path, 'read')
        if not acl_allowed:
            continue
        info = _get_file_info(entry_path)
        
        if info:
            # 计算相对路径用于前端跳转（统一使用正斜杠）
            rel_path = os.path.join(relative_path, entry)
            # 替换反斜杠为正斜杠
            rel_path = rel_path.replace(chr(92), '/')  # chr(92) = \
            info['relative_path'] = rel_path
            items.append(info)
    
    # 排序：目录在前，文件在后，按名称排序
    items.sort(key=lambda x: (not x['is_dir'], x['name'].lower()))
    
    return items


def get_breadcrumbs(relative_path):
    """
    生成面包屑导航
    """
    root_dir = current_app.config.get('FILE_BROWSER_ROOT', '/mnt/shared')
    parts = relative_path.strip('/').split('/') if relative_path else []
    
    breadcrumbs = [
        {'name': '根目录', 'path': ''}
    ]
    
    current_path = ''
    for part in parts:
        current_path = os.path.join(current_path, part)
        # 替换反斜杠
        current_path = current_path.replace(chr(92), '/')
        breadcrumbs.append({'name': part, 'path': current_path})
    
    return breadcrumbs


def format_size(size_bytes):
    """格式化文件大小"""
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
    root_dir = current_app.config.get('FILE_BROWSER_ROOT', '/mnt/shared')
    return os.path.join(root_dir, subpath)


@bp.route('/file-browser')
@bp.route('/file-browser/<path:subpath>')
@login_required
@audit_file_operation('file.list', _file_browser_audit_target)
@rbac_required(
    'file.read',
    denied_code='FILE_PERMISSION_DENIED',
    denied_message='No permission to access this path',
    include_error_details=False,
)
def file_browser(subpath=''):
    """
    文件浏览器页面
    
    Args:
        subpath: 相对于根目录的路径
    """
    try:
        # 安全校验并获取目录内容
        items = list_directory(subpath)
        breadcrumbs = get_breadcrumbs(subpath)
        
        # 获取当前路径的父目录
        parent_path = ''
        if subpath:
            parent_path = os.path.dirname(subpath.rstrip('/'))
            parent_path = parent_path.replace(chr(92), '/')
        
        # 获取根目录名称用于显示
        root_name = os.path.basename(current_app.config.get('FILE_BROWSER_ROOT', '/mnt/shared'))
        
    except FileBrowserError as exc:
        flash(str(exc), 'danger')
        items = []
        breadcrumbs = [{'name': '根目录', 'path': ''}]
        parent_path = ''
        root_name = 'shared'
    except Exception as exc:
        flash(f'读取目录失败: {exc}', 'danger')
        items = []
        breadcrumbs = [{'name': '根目录', 'path': ''}]
        parent_path = ''
        root_name = 'shared'
    
    return render_template(
        'system/file_browser.html',
        items=items,
        breadcrumbs=breadcrumbs,
        current_path=subpath,
        parent_path=parent_path,
        root_name=root_name,
        format_size=format_size
    )
