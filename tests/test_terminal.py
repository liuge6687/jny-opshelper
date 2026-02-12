from app.utils import terminal
from app.blueprints.terminal import routes as terminal_routes


def _login(client, username, password):
    return client.post(
        '/auth/login',
        data={'username': username, 'password': password},
        follow_redirects=True,
    )


def test_run_command_requires_value():
    result = terminal.run_command('')
    assert result['ok'] is False
    assert result['output'] == 'Command is required.'


def test_run_command_rejects_invalid_shell_syntax():
    result = terminal.run_command('kubectl get "pods')
    assert result['ok'] is False
    assert result['output'].startswith('Invalid command:')


def test_run_command_rejects_disallowed_prefix():
    result = terminal.run_command('kubectl apply -f deployment.yml')
    assert result['ok'] is False
    assert result['output'] == 'Command not allowed.'


def test_run_command_truncates_long_output(monkeypatch):
    class DummyResult:
        returncode = 0
        stdout = 'x' * 9001
        stderr = ''

    monkeypatch.setattr(terminal.subprocess, 'run', lambda *args, **kwargs: DummyResult())
    result = terminal.run_command('kubectl get pods')
    assert result['ok'] is True
    assert result['output'].endswith('...output truncated...')


def test_exec_returns_json_for_forbidden_user(client, seed_users):
    _login(client, seed_users['viewer']['username'], seed_users['viewer']['password'])
    response = client.post('/terminal/exec', json={'command': 'kubectl get pods'})
    assert response.status_code == 403
    assert response.get_json() == {'error': 'forbidden'}


def test_exec_uses_run_command_result(client, seed_users, monkeypatch):
    _login(client, seed_users['operator']['username'], seed_users['operator']['password'])

    monkeypatch.setattr(terminal_routes, 'run_command', lambda cmd: {'ok': True, 'output': f'ran:{cmd}'})
    monkeypatch.setattr(terminal_routes, 'log_action', lambda *args, **kwargs: None)

    response = client.post('/terminal/exec', json={'command': 'kubectl get pods'})
    assert response.status_code == 200
    assert response.get_json() == {'ok': True, 'output': 'ran:kubectl get pods'}
