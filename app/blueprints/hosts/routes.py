from datetime import datetime, timezone
from urllib.parse import urlparse

from flask import flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import or_

from . import bp
from ...extensions import db
from ...models import Host
from ...utils import ssh_client
from ...utils.audit import log_action
from ...utils.security import rbac_required

_ENV_CHOICES = ['prod', 'staging', 'dev', 'test']
_STATUS_CHOICES = ['online', 'offline', 'maintenance']
_AUTH_CHOICES = ['password', 'key']


def _safe_next(default_endpoint='hosts.index'):
    candidate = (request.args.get('next') or request.form.get('next') or '').strip()
    if not candidate:
        return url_for(default_endpoint)

    parsed = urlparse(candidate)
    if parsed.scheme or parsed.netloc or not candidate.startswith('/'):
        return url_for(default_endpoint)
    return candidate


def _clean_str(name, max_length=None):
    value = (request.form.get(name) or '').strip()
    if max_length is not None:
        value = value[:max_length]
    return value


def _normalize_host_form():
    payload = {
        'name': _clean_str('name', 128),
        'hostname': _clean_str('hostname', 255),
        'username': _clean_str('username', 64) or None,
        'auth_type': _clean_str('auth_type', 32).lower() or 'password',
        'environment': _clean_str('environment', 32).lower() or 'prod',
        'tags': _clean_str('tags', 255) or None,
        'description': _clean_str('description', 255) or None,
        'status': _clean_str('status', 16).lower() or 'online',
        'is_active': (request.form.get('is_active') or '').strip().lower() in {'1', 'true', 'on', 'yes'},
        'ssh_password': request.form.get('ssh_password', ''),
        'ssh_private_key': request.form.get('ssh_private_key', ''),
        'ssh_passphrase': request.form.get('ssh_passphrase', ''),
    }

    raw_port = _clean_str('port', 16) or '22'
    try:
        payload['port'] = int(raw_port)
    except ValueError as exc:
        raise ValueError('端口必须是整数。') from exc

    if not payload['name']:
        raise ValueError('主机名称不能为空。')
    if not payload['hostname']:
        raise ValueError('主机地址不能为空。')
    if payload['port'] < 1 or payload['port'] > 65535:
        raise ValueError('端口必须在 1-65535 之间。')
    if payload['environment'] not in _ENV_CHOICES:
        raise ValueError('环境类型不合法。')
    if payload['status'] not in _STATUS_CHOICES:
        raise ValueError('主机状态不合法。')
    if payload['auth_type'] not in _AUTH_CHOICES:
        raise ValueError('认证方式不合法。')
    if payload['auth_type'] == 'password' and not payload['username']:
        raise ValueError('密码认证时必须填写登录用户。')
    if payload['auth_type'] == 'key' and not payload['username']:
        raise ValueError('密钥认证时必须填写登录用户。')

    return payload


def _apply_payload(host, payload, preserve_secrets=False):
    secret_keys = {'ssh_password', 'ssh_private_key', 'ssh_passphrase'}
    for key, value in payload.items():
        if key in secret_keys:
            if preserve_secrets and not (value or '').strip():
                continue
            setattr(host, key, value)
            continue
        setattr(host, key, value)


def _update_host_check_status(host, result):
    host.last_check_at = datetime.now(timezone.utc)
    host.last_latency_ms = result.get('latency_ms')
    host.last_error = result.get('error')
    if result.get('ok'):
        host.status = 'online'
    else:
        host.status = 'offline'


@bp.route('/')
@login_required
@rbac_required('host.read')
def index():
    environment = (request.args.get('environment') or '').strip().lower()
    status = (request.args.get('status') or '').strip().lower()
    keyword = (request.args.get('keyword') or '').strip()
    edit_id = request.args.get('edit', type=int)

    query = Host.query.order_by(Host.environment.asc(), Host.name.asc())
    if environment:
        query = query.filter(Host.environment == environment)
    if status:
        if status == 'disabled':
            query = query.filter(Host.is_active.is_(False))
        else:
            query = query.filter(Host.status == status, Host.is_active.is_(True))
    if keyword:
        like_value = f'%{keyword}%'
        query = query.filter(
            or_(
                Host.name.ilike(like_value),
                Host.hostname.ilike(like_value),
                Host.tags.ilike(like_value),
                Host.description.ilike(like_value),
            )
        )

    items = query.all()
    editing_host = db.session.get(Host, edit_id) if edit_id else None
    stats = {
        'total': Host.query.count(),
        'active': Host.query.filter_by(is_active=True).count(),
        'online': Host.query.filter_by(is_active=True, status='online').count(),
        'maintenance': Host.query.filter_by(is_active=True, status='maintenance').count(),
    }

    return render_template(
        'hosts/index.html',
        items=items,
        stats=stats,
        editing_host=editing_host,
        environment=environment,
        status=status,
        keyword=keyword,
        env_choices=_ENV_CHOICES,
        status_choices=_STATUS_CHOICES,
        auth_choices=_AUTH_CHOICES,
    )


@bp.route('/create', methods=['POST'])
@login_required
@rbac_required('host.write')
def create():
    next_url = _safe_next()
    try:
        payload = _normalize_host_form()
    except ValueError as exc:
        flash(str(exc), 'warning')
        return redirect(next_url)

    if Host.query.filter_by(name=payload['name']).first() is not None:
        flash(f'主机名称已存在: {payload["name"]}', 'warning')
        return redirect(next_url)

    host = Host()
    _apply_payload(host, payload)
    db.session.add(host)
    db.session.commit()
    log_action(current_user.id, 'host.create', host.name, 'success', f'hostname={host.hostname}')
    flash(f'主机已创建: {host.name}', 'success')
    return redirect(url_for('hosts.index', edit=host.id))


@bp.route('/<int:host_id>/update', methods=['POST'])
@login_required
@rbac_required('host.write')
def update(host_id):
    next_url = _safe_next()
    host = db.session.get(Host, host_id)
    if host is None:
        flash(f'主机不存在: #{host_id}', 'warning')
        return redirect(next_url)

    try:
        payload = _normalize_host_form()
    except ValueError as exc:
        flash(str(exc), 'warning')
        return redirect(next_url)

    existing = Host.query.filter(Host.name == payload['name'], Host.id != host.id).first()
    if existing is not None:
        flash(f'主机名称已存在: {payload["name"]}', 'warning')
        return redirect(next_url)

    _apply_payload(host, payload, preserve_secrets=True)
    db.session.add(host)
    db.session.commit()
    log_action(current_user.id, 'host.update', host.name, 'success', f'hostname={host.hostname}; status={host.status}')
    flash(f'主机已更新: {host.name}', 'success')
    return redirect(url_for('hosts.index', edit=host.id))


@bp.route('/<int:host_id>/toggle-active', methods=['POST'])
@login_required
@rbac_required('host.write')
def toggle_active(host_id):
    next_url = _safe_next()
    host = db.session.get(Host, host_id)
    if host is None:
        flash(f'主机不存在: #{host_id}', 'warning')
        return redirect(next_url)

    host.is_active = not host.is_active
    db.session.add(host)
    db.session.commit()
    action = 'enabled' if host.is_active else 'disabled'
    log_action(current_user.id, 'host.toggle', host.name, 'success', action)
    flash(f'主机已{"启用" if host.is_active else "停用"}: {host.name}', 'success')
    return redirect(next_url)


@bp.route('/<int:host_id>/test-ssh', methods=['POST'])
@login_required
@rbac_required('host.write')
def test_ssh(host_id):
    next_url = _safe_next()
    host = db.session.get(Host, host_id)
    if host is None:
        flash(f'主机不存在: #{host_id}', 'warning')
        return redirect(next_url)

    result = ssh_client.test_ssh_connection(host)
    _update_host_check_status(host, result)
    db.session.add(host)
    db.session.commit()

    detail = result.get('message') or result.get('error') or ''
    log_action(current_user.id, 'host.ssh_test', host.name, 'success' if result.get('ok') else 'failed', detail[:500])
    if result.get('ok'):
        latency = result.get('latency_ms')
        latency_text = f'，耗时 {latency} ms' if latency is not None else ''
        flash(f'SSH 连接成功: {host.name}{latency_text}', 'success')
    else:
        flash(f'SSH 连接失败: {host.name}，{detail or "未知错误"}', 'warning')
    return redirect(next_url)


@bp.route('/<int:host_id>/delete', methods=['POST'])
@login_required
@rbac_required('host.delete')
def delete(host_id):
    next_url = _safe_next()
    host = db.session.get(Host, host_id)
    if host is None:
        flash(f'主机不存在: #{host_id}', 'warning')
        return redirect(next_url)

    host_name = host.name
    db.session.delete(host)
    db.session.commit()
    log_action(current_user.id, 'host.delete', host_name, 'success', 'deleted')
    flash(f'主机已删除: {host_name}', 'success')
    return redirect(url_for('hosts.index'))
