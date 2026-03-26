from datetime import datetime, timezone

from flask import jsonify, render_template, request
from flask_login import current_user, login_required

from . import bp
from ...extensions import db
from ...models import JobRun, JobSchedule, JobTemplate
from ...utils.audit import log_action
from ...utils.job_executor import JobExecutionError, JobParameterError, execute_job, normalize_job_params
from ...utils.security import rbac_required


def _json_error(code, message, status=400, details=None):
    payload = {
        'success': False,
        'error': {
            'code': code,
            'message': message,
        },
    }
    if details is not None:
        payload['error']['details'] = details
    return jsonify(payload), status


def _is_admin():
    return (getattr(current_user, 'role_name', '') or '').strip().lower() == 'admin'


def _template_permission_ok(template, params):
    namespace = (params or {}).get('namespace')
    checker = getattr(current_user, 'has_rbac_permission', lambda *_args, **_kwargs: False)
    return checker(template.required_permission, namespace=namespace)


def _normalize_params(template, params):
    try:
        return normalize_job_params(template.default_params or {}, params)
    except JobParameterError as exc:
        raise JobParameterError(str(exc)) from exc


@bp.route('/')
@login_required
@rbac_required('job.read')
def index():
    return render_template('jobs/index.html')


@bp.route('/templates')
@rbac_required('job.read')
def templates():
    rows = JobTemplate.query.filter_by(is_active=True).order_by(JobTemplate.code.asc()).all()
    return jsonify(
        {
            'success': True,
            'data': [
                {
                    'id': item.id,
                    'code': item.code,
                    'name': item.name,
                    'description': item.description,
                    'required_permission': item.required_permission,
                    'default_params': item.default_params or {},
                }
                for item in rows
            ],
        }
    )


@bp.route('/run', methods=['POST'])
@rbac_required('job.run')
def run_job():
    payload = request.get_json(silent=True) or {}
    template_code = (payload.get('template_code') or '').strip()
    params = payload.get('params') or {}
    if not template_code:
        return _json_error('JOB_TEMPLATE_REQUIRED', 'template_code is required', 400)
    if not isinstance(params, dict):
        return _json_error('JOB_PARAMS_INVALID', 'params must be a JSON object', 400)

    template = JobTemplate.query.filter_by(code=template_code, is_active=True).first()
    if template is None:
        return _json_error('JOB_TEMPLATE_NOT_FOUND', f'Template not found: {template_code}', 404)

    try:
        normalized_params = _normalize_params(template, params)
    except JobParameterError as exc:
        return _json_error('JOB_PARAMS_INVALID', str(exc), 400)

    if not _template_permission_ok(template, normalized_params):
        log_action(current_user.id, 'job.run', template_code, 'failed', 'template_permission_denied')
        return _json_error('JOB_TEMPLATE_PERMISSION_DENIED', 'No permission to run this template', 403)

    now = datetime.now(timezone.utc)
    run = JobRun(
        template_id=template.id,
        user_id=current_user.id,
        username=current_user.username,
        status='running',
        params=normalized_params,
        started_at=now,
        result_payload={},
    )
    db.session.add(run)
    db.session.flush()

    try:
        merged_params, result_payload, duration_ms = execute_job(
            handler=template.handler,
            default_params={},
            runtime_params=normalized_params,
        )
        run.status = 'success'
        run.params = merged_params
        run.result_payload = result_payload
        run.result_message = 'ok'
        run.duration_ms = duration_ms
        run.finished_at = datetime.now(timezone.utc)
        db.session.commit()
        log_action(current_user.id, 'job.run', f'{template.code}#{run.id}', 'success', f'duration={duration_ms}ms')
        return jsonify({'success': True, 'data': run.to_dict()})
    except JobExecutionError as exc:
        run.status = 'failed'
        run.result_message = str(exc)
        run.result_payload = {}
        run.finished_at = datetime.now(timezone.utc)
        run.duration_ms = int((run.finished_at - run.started_at).total_seconds() * 1000)
        db.session.commit()
        log_action(current_user.id, 'job.run', f'{template.code}#{run.id}', 'failed', str(exc)[:500])
        return _json_error('JOB_EXECUTION_FAILED', str(exc), 500, {'run_id': run.id})


@bp.route('/schedule', methods=['POST'])
@rbac_required('job.schedule')
def schedule_job():
    payload = request.get_json(silent=True) or {}
    template_code = (payload.get('template_code') or '').strip()
    cron_expr = (payload.get('cron_expr') or '').strip() or '*/30 * * * *'
    params = payload.get('params') or {}
    next_run_raw = (payload.get('next_run_at') or '').strip()

    if not template_code:
        return _json_error('JOB_TEMPLATE_REQUIRED', 'template_code is required', 400)
    if not isinstance(params, dict):
        return _json_error('JOB_PARAMS_INVALID', 'params must be a JSON object', 400)

    template = JobTemplate.query.filter_by(code=template_code, is_active=True).first()
    if template is None:
        return _json_error('JOB_TEMPLATE_NOT_FOUND', f'Template not found: {template_code}', 404)

    try:
        normalized_params = _normalize_params(template, params)
    except JobParameterError as exc:
        return _json_error('JOB_PARAMS_INVALID', str(exc), 400)

    if not _template_permission_ok(template, normalized_params):
        log_action(current_user.id, 'job.schedule', template_code, 'failed', 'template_permission_denied')
        return _json_error('JOB_TEMPLATE_PERMISSION_DENIED', 'No permission to schedule this template', 403)

    next_run_at = None
    if next_run_raw:
        try:
            next_run_at = datetime.fromisoformat(next_run_raw.replace('Z', '+00:00'))
            if next_run_at.tzinfo is None:
                next_run_at = next_run_at.replace(tzinfo=timezone.utc)
        except ValueError:
            return _json_error('JOB_NEXT_RUN_INVALID', 'next_run_at must be ISO datetime', 400)

    item = JobSchedule(
        template_id=template.id,
        user_id=current_user.id,
        username=current_user.username,
        cron_expr=cron_expr,
        next_run_at=next_run_at,
        params=normalized_params,
        is_active=True,
    )
    db.session.add(item)
    db.session.commit()
    log_action(current_user.id, 'job.schedule', f'{template.code}#{item.id}', 'success', cron_expr)
    return jsonify({'success': True, 'data': item.to_dict()})


@bp.route('/history')
@rbac_required('job.read')
def history():
    page = max(1, request.args.get('page', 1, type=int) or 1)
    per_page = max(1, min(request.args.get('per_page', 20, type=int) or 20, 100))
    query = JobRun.query.order_by(JobRun.created_at.desc())
    if not _is_admin():
        query = query.filter(JobRun.user_id == current_user.id)

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    return jsonify(
        {
            'success': True,
            'data': [row.to_dict() for row in pagination.items],
            'meta': {
                'page': page,
                'per_page': per_page,
                'total': pagination.total,
                'pages': pagination.pages,
            },
        }
    )


@bp.route('/<int:job_id>')
@rbac_required('job.read')
def detail(job_id):
    row = db.session.get(JobRun, job_id)
    if row is None:
        return _json_error('JOB_RUN_NOT_FOUND', f'Run not found: {job_id}', 404)
    if not _is_admin() and row.user_id != current_user.id:
        return _json_error('JOB_RUN_FORBIDDEN', 'No permission to view this run', 403)
    return jsonify({'success': True, 'data': row.to_dict()})
