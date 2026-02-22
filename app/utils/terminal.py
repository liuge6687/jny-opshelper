import shlex
import subprocess

from flask import current_app, has_app_context

from .k8s_security import CommandFilter, K8sSecurityService

ALLOWED_PREFIXES = [
    ['kubectl', 'get'],
    ['kubectl', 'describe'],
    ['kubectl', 'logs'],
    ['kubectl', 'top'],
]
MAX_COMMAND_LENGTH = 200
MAX_OUTPUT_LENGTH = 8000


def run_command(cmd: str, timeout=10):
    raw = (cmd or '').strip()
    if not raw:
        return {'ok': False, 'output': 'Command is required.'}
    if len(raw) > MAX_COMMAND_LENGTH:
        return {'ok': False, 'output': 'Command too long.'}

    try:
        args = shlex.split(raw)
    except ValueError as exc:
        return {'ok': False, 'output': f'Invalid command: {exc}'}

    passed, message = CommandFilter.filter_command(raw)
    if not passed:
        return {'ok': False, 'output': message}

    safe, warning = K8sSecurityService.check_command_safety(raw)
    if not safe:
        return {'ok': False, 'output': warning}

    risk_keywords = []
    if has_app_context():
        risk_keywords = current_app.config.get('RISK_COMMANDS', [])
    for keyword in risk_keywords:
        if keyword and keyword.lower() in raw.lower():
            return {'ok': False, 'output': f'Blocked by policy keyword: {keyword}'}

    if not _is_allowed(args):
        return {'ok': False, 'output': 'Command not allowed.'}

    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except Exception as exc:
        return {'ok': False, 'output': str(exc)}

    output = ((result.stdout or '') + (result.stderr or '')).strip()
    if len(output) > MAX_OUTPUT_LENGTH:
        output = output[:MAX_OUTPUT_LENGTH] + '\n...output truncated...'
    return {'ok': result.returncode == 0, 'output': output}


def _is_allowed(args):
    if not args:
        return False
    for prefix in ALLOWED_PREFIXES:
        if args[: len(prefix)] == prefix:
            return True
    return False
