from datetime import datetime, timezone
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

from flask import flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from . import bp
from ...extensions import db
from ...models import Host, NotificationChannel, NotificationLog, serialize_utc_datetime
from ...utils import ssh_client
from ...utils.alert_service import AlertService
from ...utils.host_monitor_scheduler import (
    get_host_poller_interval_options,
    get_host_poller_settings,
    save_host_poller_settings,
    trigger_host_monitor_cycle_async,
)
from ...utils.metrics import get_metrics
from ...utils.monitor_service import (
    get_alert_overview,
    get_recent_history,
    record_host_snapshot,
    record_system_snapshot,
)
from ...utils.notification_service import NotificationService
from ...utils.security import rbac_required, role_required


def _safe_next(default_endpoint='monitor.notifications'):
    candidate = (request.args.get('next') or request.form.get('next') or '').strip()
    if not candidate:
        return url_for(default_endpoint)

    parsed = urlparse(candidate)
    if parsed.scheme or parsed.netloc or not candidate.startswith('/'):
        return url_for(default_endpoint)
    return candidate


def _display_timezone():
    return ZoneInfo('Asia/Shanghai')


def _format_display_datetime(value):
    if not value:
        return '-'
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace('Z', '+00:00'))
        except ValueError:
            return value
    if not isinstance(value, datetime):
        return str(value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(_display_timezone()).strftime('%Y-%m-%d %H:%M:%S %Z')


def _parse_notification_form():
    name = (request.form.get('name') or '').strip()[:128]
    channel_type = (request.form.get('channel_type') or '').strip().lower() or 'wecom_webhook'
    webhook_url = (request.form.get('webhook_url') or '').strip()
    keyword = (request.form.get('keyword') or '').strip()[:64] or None
    description = (request.form.get('description') or '').strip()[:255] or None
    mention_mobile_list = [
        item.strip()
        for item in (request.form.get('mention_mobile_list') or '').replace('\r', '\n').replace(',', '\n').split('\n')
        if item.strip()
    ]
    events = [item for item in request.form.getlist('events') if item in NotificationService.get_available_events()]
    enabled = (request.form.get('enabled') or '').strip().lower() in {'1', 'true', 'on', 'yes'}

    if not name:
        raise ValueError('通知渠道名称不能为空。')
    if channel_type != 'wecom_webhook':
        raise ValueError('当前仅支持企业微信 webhook。')

    return {
        'name': name,
        'channel_type': channel_type,
        'webhook_url': webhook_url,
        'keyword': keyword,
        'description': description,
        'mention_mobile_list': mention_mobile_list,
        'events': events,
        'enabled': enabled,
    }


@bp.route('/')
@login_required
def index():
    host_poller_settings = get_host_poller_settings()
    host_poller_settings['last_run_at_display'] = _format_display_datetime(host_poller_settings.get('last_run_at'))
    return render_template(
        'monitor/metrics.html',
        host_poller_settings=host_poller_settings,
        host_poller_interval_options=get_host_poller_interval_options(),
    )


@bp.route('/api')
@login_required
def api_metrics():
    metrics = get_metrics()
    record_system_snapshot(metrics)
    return jsonify(metrics)


@bp.route('/api/history')
@login_required
def api_history():
    minutes = request.args.get('minutes', 60, type=int)
    limit = request.args.get('limit', 600, type=int)
    return jsonify({'points': get_recent_history(minutes=minutes, limit=limit)})


@bp.route('/api/alerts')
@login_required
def api_alerts():
    return jsonify(get_alert_overview())


@bp.route('/api/hosts')
@login_required
@rbac_required('host.read')
def api_hosts():
    rows = Host.query.order_by(Host.environment.asc(), Host.name.asc()).all()
    return jsonify(
        {
            'items': [
                {
                    'id': item.id,
                    'name': item.name,
                    'hostname': item.hostname,
                    'environment': item.environment,
                    'status': item.status,
                    'is_active': item.is_active,
                    'last_check_at': serialize_utc_datetime(item.last_check_at),
                    'last_latency_ms': item.last_latency_ms,
                }
                for item in rows
            ]
        }
    )


@bp.route('/api/hosts/<int:host_id>')
@login_required
@rbac_required('host.read')
def api_host_detail(host_id):
    item = db.session.get(Host, host_id)
    if item is None:
        return jsonify({'error': 'host_not_found'}), 404
    return jsonify({'item': item.to_dict()})


@bp.route('/api/hosts/<int:host_id>/metrics')
@login_required
@rbac_required('host.read')
def api_host_metrics(host_id):
    item = db.session.get(Host, host_id)
    if item is None:
        return jsonify({'error': 'host_not_found'}), 404
    if not item.is_active:
        return jsonify({'error': 'host_disabled'}), 400

    payload = ssh_client.get_linux_host_metrics(item)
    record_host_snapshot(item, payload)
    status = 200 if payload.get('ok') else 502
    return jsonify({'host': item.to_dict(), **payload}), status


@bp.route('/poller/update', methods=['POST'])
@login_required
@role_required('admin')
def update_host_poller():
    next_url = _safe_next(default_endpoint='monitor.index')
    enabled = (request.form.get('enabled') or '').strip().lower() in {'1', 'true', 'on', 'yes'}
    interval_seconds = request.form.get('interval_seconds', type=int) or 300
    settings = save_host_poller_settings(enabled=enabled, interval_seconds=interval_seconds)
    flash(
        f'Host poller updated: {"enabled" if settings["enabled"] else "disabled"}, '
        f'interval={settings["interval_seconds"]}s',
        'success',
    )
    return redirect(next_url)


@bp.route('/poller/run', methods=['POST'])
@login_required
@role_required('admin')
def run_host_poller_now():
    next_url = _safe_next(default_endpoint='monitor.index')
    started = trigger_host_monitor_cycle_async()
    if started:
        flash('Host poller started in background. Refresh this page in a few seconds to see the result.', 'success')
    else:
        flash('Host poller is already running. Please wait for the current cycle to finish.', 'warning')
    return redirect(next_url)


@bp.route('/notifications')
@login_required
@role_required('admin')
def notifications():
    edit_id = request.args.get('edit', type=int)
    editing_channel = db.session.get(NotificationChannel, edit_id) if edit_id else None
    channels = NotificationService.list_channels(enabled_only=False)
    recent_logs = NotificationLog.query.order_by(NotificationLog.created_at.desc()).limit(20).all()
    return render_template(
        'monitor/notifications.html',
        channels=channels,
        recent_logs=recent_logs,
        editing_channel=editing_channel,
        event_choices=NotificationService.get_available_events(),
    )


@bp.route('/notifications/create', methods=['POST'])
@login_required
@role_required('admin')
def create_notification_channel():
    next_url = _safe_next()
    try:
        payload = _parse_notification_form()
    except ValueError as exc:
        flash(str(exc), 'warning')
        return redirect(next_url)

    if NotificationChannel.query.filter_by(name=payload['name']).first() is not None:
        flash(f'通知渠道名称已存在: {payload["name"]}', 'warning')
        return redirect(next_url)

    if not payload['webhook_url']:
        flash('Webhook 地址不能为空。', 'warning')
        return redirect(next_url)

    channel = NotificationChannel(
        name=payload['name'],
        channel_type=payload['channel_type'],
        keyword=payload['keyword'],
        description=payload['description'],
        mention_mobile_list=payload['mention_mobile_list'],
        events=payload['events'],
        enabled=payload['enabled'],
    )
    channel.webhook_url = payload['webhook_url']
    db.session.add(channel)
    db.session.commit()
    flash(f'通知渠道已创建: {channel.name}', 'success')
    return redirect(url_for('monitor.notifications', edit=channel.id))


@bp.route('/notifications/<int:channel_id>/update', methods=['POST'])
@login_required
@role_required('admin')
def update_notification_channel(channel_id):
    next_url = _safe_next()
    channel = db.session.get(NotificationChannel, channel_id)
    if channel is None:
        flash(f'通知渠道不存在: #{channel_id}', 'warning')
        return redirect(next_url)

    try:
        payload = _parse_notification_form()
    except ValueError as exc:
        flash(str(exc), 'warning')
        return redirect(next_url)

    existing = NotificationChannel.query.filter(
        NotificationChannel.name == payload['name'],
        NotificationChannel.id != channel.id,
    ).first()
    if existing is not None:
        flash(f'通知渠道名称已存在: {payload["name"]}', 'warning')
        return redirect(next_url)

    channel.name = payload['name']
    channel.channel_type = payload['channel_type']
    channel.keyword = payload['keyword']
    channel.description = payload['description']
    channel.mention_mobile_list = payload['mention_mobile_list']
    channel.events = payload['events']
    channel.enabled = payload['enabled']
    if payload['webhook_url']:
        channel.webhook_url = payload['webhook_url']

    db.session.add(channel)
    db.session.commit()
    flash(f'通知渠道已更新: {channel.name}', 'success')
    return redirect(url_for('monitor.notifications', edit=channel.id))


@bp.route('/notifications/<int:channel_id>/toggle', methods=['POST'])
@login_required
@role_required('admin')
def toggle_notification_channel(channel_id):
    next_url = _safe_next()
    channel = db.session.get(NotificationChannel, channel_id)
    if channel is None:
        flash(f'通知渠道不存在: #{channel_id}', 'warning')
        return redirect(next_url)

    channel.enabled = not channel.enabled
    db.session.add(channel)
    db.session.commit()
    flash(f'通知渠道已{"启用" if channel.enabled else "停用"}: {channel.name}', 'success')
    return redirect(next_url)


@bp.route('/notifications/<int:channel_id>/test', methods=['POST'])
@login_required
@role_required('admin')
def test_notification_channel(channel_id):
    next_url = _safe_next()
    ok = NotificationService.send_test_message(channel_id)
    flash('测试消息已发送。' if ok else '测试消息发送失败，请检查日志。', 'success' if ok else 'warning')
    return redirect(next_url)


@bp.route('/notifications/<int:channel_id>/delete', methods=['POST'])
@login_required
@role_required('admin')
def delete_notification_channel(channel_id):
    next_url = _safe_next()
    channel = db.session.get(NotificationChannel, channel_id)
    if channel is None:
        flash(f'通知渠道不存在: #{channel_id}', 'warning')
        return redirect(next_url)

    channel_name = channel.name
    db.session.delete(channel)
    db.session.commit()
    flash(f'通知渠道已删除: {channel_name}', 'success')
    return redirect(url_for('monitor.notifications'))


@bp.route('/alerts/<int:alert_id>/ack', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def acknowledge_alert(alert_id):
    ok = AlertService.acknowledge_alert(alert_id, current_user.id)
    return jsonify({'ok': ok}), (200 if ok else 404)


@bp.route('/alerts/<int:alert_id>/resolve', methods=['POST'])
@login_required
@role_required('operator', 'admin')
def resolve_alert(alert_id):
    ok = AlertService.resolve_alert(alert_id)
    return jsonify({'ok': ok}), (200 if ok else 404)
