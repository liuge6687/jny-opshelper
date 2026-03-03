from datetime import datetime, timezone

from flask import jsonify
from sqlalchemy import text

from . import bp
from ...extensions import db


@bp.route('/live')
def live():
    return jsonify(
        {
            'status': 'ok',
            'service': 'opshelper',
            'timestamp': datetime.now(timezone.utc).isoformat(),
        }
    )


@bp.route('/ready')
def ready():
    checks = {}
    status_code = 200
    overall = 'ready'

    try:
        db.session.execute(text('SELECT 1'))
        checks['database'] = 'ok'
    except Exception as exc:
        checks['database'] = f'failed: {exc}'
        overall = 'not_ready'
        status_code = 503

    return (
        jsonify(
            {
                'status': overall,
                'checks': checks,
                'timestamp': datetime.now(timezone.utc).isoformat(),
            }
        ),
        status_code,
    )
