from collections import defaultdict
from datetime import datetime, timedelta, timezone

from flask import jsonify, render_template, request
from flask_login import login_required
from sqlalchemy import case, func

from . import bp
from ...extensions import db
from ...models import AuditLog
from ...utils.security import role_required


@bp.route('/')
@login_required
@role_required('admin')
def index():
    logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(200).all()
    return render_template('audit/logs.html', logs=logs)


def _rbac_window_query(hours):
    safe_hours = max(1, min(int(hours or 24), 24 * 30))
    since = datetime.now(timezone.utc) - timedelta(hours=safe_hours)
    return AuditLog.query.filter(
        AuditLog.action == 'rbac.check',
        AuditLog.created_at >= since,
    )


def _safe_hours():
    return max(1, min(request.args.get('hours', 24, type=int) or 24, 24 * 30))


def _safe_limit(default=50):
    return max(1, min(request.args.get('limit', default, type=int) or default, 500))


def _safe_page():
    return max(1, request.args.get('page', 1, type=int) or 1)


def _bucket_minutes():
    raw = (request.args.get('bucket') or '1h').strip().lower()
    mapping = {
        '5m': 5,
        '15m': 15,
        '30m': 30,
        '1h': 60,
        '3h': 180,
        '6h': 360,
    }
    return mapping.get(raw, 60)


def _extract_reason(detail):
    text = (detail or '').strip()
    if not text:
        return 'unknown'
    marker = 'reason='
    idx = text.find(marker)
    if idx < 0:
        return 'unknown'
    return text[idx + len(marker) :].split(';', 1)[0].strip() or 'unknown'


def _permission_stats(hours):
    rows = (
        db.session.query(AuditLog.target, AuditLog.result, func.count(AuditLog.id))
        .filter(
            AuditLog.action == 'rbac.check',
            AuditLog.created_at >= datetime.now(timezone.utc) - timedelta(hours=hours),
        )
        .group_by(AuditLog.target, AuditLog.result)
        .all()
    )

    merged = defaultdict(lambda: {'success': 0, 'failed': 0, 'total': 0})
    for target, result, count in rows:
        permission_codes = [p.strip() for p in (target or '').split(',') if p.strip()]
        if not permission_codes:
            permission_codes = ['unknown']
        key = 'success' if (result or '').lower() == 'success' else 'failed'
        for code in permission_codes:
            merged[code][key] += int(count)
            merged[code]['total'] += int(count)

    return [
        {
            'permission_code': code,
            'success_count': stats['success'],
            'failed_count': stats['failed'],
            'total_count': stats['total'],
        }
        for code, stats in sorted(merged.items(), key=lambda item: item[1]['total'], reverse=True)
    ]


def _user_stats(hours):
    rows = (
        db.session.query(
            AuditLog.user_id,
            AuditLog.username,
            func.sum(case((AuditLog.result == 'success', 1), else_=0)).label('success_count'),
            func.sum(case((AuditLog.result != 'success', 1), else_=0)).label('failed_count'),
            func.count(AuditLog.id).label('total_count'),
        )
        .filter(
            AuditLog.action == 'rbac.check',
            AuditLog.created_at >= datetime.now(timezone.utc) - timedelta(hours=hours),
        )
        .group_by(AuditLog.user_id, AuditLog.username)
        .order_by(func.count(AuditLog.id).desc())
        .all()
    )
    result = []
    for user_id, username, success_count, failed_count, total_count in rows:
        result.append(
            {
                'user_id': user_id,
                'username': username or 'anonymous',
                'success_count': int(success_count or 0),
                'failed_count': int(failed_count or 0),
                'total_count': int(total_count or 0),
            }
        )
    return result


def _namespace_stats(hours):
    namespace_col = func.coalesce(AuditLog.namespace, 'unknown')
    rows = (
        db.session.query(
            namespace_col.label('namespace'),
            func.sum(case((AuditLog.result == 'success', 1), else_=0)).label('success_count'),
            func.sum(case((AuditLog.result != 'success', 1), else_=0)).label('failed_count'),
            func.count(AuditLog.id).label('total_count'),
        )
        .filter(
            AuditLog.action == 'rbac.check',
            AuditLog.created_at >= datetime.now(timezone.utc) - timedelta(hours=hours),
        )
        .group_by(namespace_col)
        .order_by(func.count(AuditLog.id).desc())
        .all()
    )
    result = []
    for namespace, success_count, failed_count, total_count in rows:
        result.append(
            {
                'namespace': namespace or 'unknown',
                'success_count': int(success_count or 0),
                'failed_count': int(failed_count or 0),
                'total_count': int(total_count or 0),
            }
        )
    return result


def _chart_data(success_count, failed_count, permission_items, user_items, namespace_items):
    return {
        'result_pie': {
            'labels': ['success', 'failed'],
            'series': [success_count, failed_count],
        },
        'permission_bar': {
            'labels': [item['permission_code'] for item in permission_items],
            'datasets': [
                {'label': 'success', 'data': [item['success_count'] for item in permission_items]},
                {'label': 'failed', 'data': [item['failed_count'] for item in permission_items]},
            ],
        },
        'user_bar': {
            'labels': [item['username'] for item in user_items],
            'datasets': [
                {'label': 'success', 'data': [item['success_count'] for item in user_items]},
                {'label': 'failed', 'data': [item['failed_count'] for item in user_items]},
            ],
        },
        'namespace_bar': {
            'labels': [item['namespace'] for item in namespace_items],
            'datasets': [
                {'label': 'success', 'data': [item['success_count'] for item in namespace_items]},
                {'label': 'failed', 'data': [item['failed_count'] for item in namespace_items]},
            ],
        },
    }


def _timeseries(hours, bucket_minutes):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    bucket_seconds = bucket_minutes * 60
    rows = (
        AuditLog.query.filter(
            AuditLog.action == 'rbac.check',
            AuditLog.created_at >= since,
        )
        .order_by(AuditLog.created_at.asc())
        .all()
    )

    slots = defaultdict(lambda: {'success_count': 0, 'failed_count': 0, 'total_count': 0})
    for row in rows:
        if not row.created_at:
            continue
        ts = row.created_at
        epoch = int(ts.timestamp())
        bucket_epoch = epoch - (epoch % bucket_seconds)
        bucket_dt = datetime.fromtimestamp(bucket_epoch, tz=timezone.utc)
        bucket_key = bucket_dt.isoformat()
        if (row.result or '').lower() == 'success':
            slots[bucket_key]['success_count'] += 1
        else:
            slots[bucket_key]['failed_count'] += 1
        slots[bucket_key]['total_count'] += 1

    # Fill empty buckets for smooth charts.
    now = datetime.now(timezone.utc)
    start_epoch = int(since.timestamp()) - (int(since.timestamp()) % bucket_seconds)
    end_epoch = int(now.timestamp()) - (int(now.timestamp()) % bucket_seconds)
    items = []
    for bucket_epoch in range(start_epoch, end_epoch + bucket_seconds, bucket_seconds):
        bucket_key = datetime.fromtimestamp(bucket_epoch, tz=timezone.utc).isoformat()
        stats = slots.get(bucket_key, {'success_count': 0, 'failed_count': 0, 'total_count': 0})
        items.append({'bucket_start': bucket_key, **stats})
    return items


def _failure_items(hours, page, limit, reason_code='', username=''):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    query = AuditLog.query.filter(
        AuditLog.action == 'rbac.check',
        AuditLog.created_at >= since,
        AuditLog.result != 'success',
    )
    if username:
        query = query.filter(AuditLog.username.ilike(f'%{username}%'))
    if reason_code:
        query = query.filter(AuditLog.result_detail.ilike(f'%reason={reason_code}%'))

    items = query.order_by(AuditLog.created_at.desc()).paginate(page=page, per_page=limit, error_out=False)
    rows = []
    for row in items.items:
        reason = _extract_reason(row.result_detail)
        rows.append(
            {
                'id': row.id,
                'user_id': row.user_id,
                'username': row.username,
                'permission_code': row.target,
                'namespace': row.namespace,
                'reason_code': reason,
                'detail': row.result_detail,
                'created_at': row.created_at.isoformat() if row.created_at else None,
            }
        )
    return rows, items.total, items.pages


def _high_risk_cards(hours):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    failed_rows = (
        AuditLog.query.filter(
            AuditLog.action == 'rbac.check',
            AuditLog.created_at >= since,
            AuditLog.result != 'success',
        )
        .order_by(AuditLog.created_at.desc())
        .all()
    )

    delete_failures = 0
    forbidden_by_user = defaultdict(int)
    path_escape_attempts = 0
    for row in failed_rows:
        target = (row.target or '').lower()
        detail = (row.result_detail or '').lower()
        reason = _extract_reason(row.result_detail)

        if 'delete' in target:
            delete_failures += 1
        if reason == 'RBAC_FORBIDDEN':
            forbidden_by_user[row.username or 'anonymous'] += 1
        if '..' in target or 'traversal' in detail or 'outside' in detail:
            path_escape_attempts += 1

    top_user = None
    if forbidden_by_user:
        top_user = max(forbidden_by_user.items(), key=lambda item: item[1])

    return {
        'delete_failure_count': delete_failures,
        'top_forbidden_user': {
            'username': top_user[0] if top_user else None,
            'count': top_user[1] if top_user else 0,
        },
        'path_escape_attempts': path_escape_attempts,
    }


@bp.route('/dashboard')
@login_required
@role_required('admin')
def dashboard():
    return render_template('audit/dashboard.html')


@bp.route('/api/stats')
@login_required
@role_required('admin')
def rbac_stats():
    hours = _safe_hours()
    query = _rbac_window_query(hours)
    success_count = query.filter(AuditLog.result == 'success').count()
    failed_count = query.filter(AuditLog.result != 'success').count()
    permission_items = _permission_stats(hours)
    user_items = _user_stats(hours)
    namespace_items = _namespace_stats(hours)
    high_risk = _high_risk_cards(hours)
    return jsonify(
        {
            'success': True,
            'window_hours': hours,
            'summary': {
                'success_count': success_count,
                'failed_count': failed_count,
                'total_count': success_count + failed_count,
            },
            'by_permission': permission_items,
            'by_user': user_items,
            'by_namespace': namespace_items,
            'high_risk': high_risk,
            'charts': _chart_data(success_count, failed_count, permission_items, user_items, namespace_items),
            'meta': {'hours': hours},
        }
    )


@bp.route('/api/stats/summary')
@login_required
@role_required('admin')
def rbac_stats_summary():
    hours = max(1, min(request.args.get('hours', 24, type=int) or 24, 24 * 30))
    query = _rbac_window_query(hours)
    success_count = query.filter(AuditLog.result == 'success').count()
    failed_count = query.filter(AuditLog.result != 'success').count()
    return jsonify(
        {
            'window_hours': hours,
            'success_count': success_count,
            'failed_count': failed_count,
            'total_count': success_count + failed_count,
        }
    )


@bp.route('/api/stats/permission')
@login_required
@role_required('admin')
def rbac_stats_by_permission():
    hours = max(1, min(request.args.get('hours', 24, type=int) or 24, 24 * 30))
    return jsonify({'window_hours': hours, 'items': _permission_stats(hours)})


@bp.route('/api/stats/user')
@login_required
@role_required('admin')
def rbac_stats_by_user():
    hours = max(1, min(request.args.get('hours', 24, type=int) or 24, 24 * 30))
    return jsonify({'window_hours': hours, 'items': _user_stats(hours)})


@bp.route('/api/stats/namespace')
@login_required
@role_required('admin')
def rbac_stats_by_namespace():
    hours = _safe_hours()
    return jsonify({'window_hours': hours, 'items': _namespace_stats(hours)})


@bp.route('/api/stats/timeseries')
@login_required
@role_required('admin')
def rbac_stats_timeseries():
    hours = _safe_hours()
    bucket_minutes = _bucket_minutes()
    items = _timeseries(hours=hours, bucket_minutes=bucket_minutes)
    return jsonify(
        {
            'success': True,
            'data': items,
            'meta': {
                'hours': hours,
                'bucket_minutes': bucket_minutes,
                'count': len(items),
            },
        }
    )


@bp.route('/api/stats/failures')
@login_required
@role_required('admin')
def rbac_stats_failures():
    hours = _safe_hours()
    page = _safe_page()
    limit = _safe_limit(20)
    reason_code = (request.args.get('code') or '').strip()
    username = (request.args.get('username') or '').strip()
    items, total, pages = _failure_items(hours=hours, page=page, limit=limit, reason_code=reason_code, username=username)
    return jsonify(
        {
            'success': True,
            'data': items,
            'meta': {
                'hours': hours,
                'page': page,
                'limit': limit,
                'total': total,
                'pages': pages,
                'code': reason_code or None,
                'username': username or None,
            },
        }
    )
