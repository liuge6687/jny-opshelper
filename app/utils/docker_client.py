import json
import subprocess


class DockerClientError(RuntimeError):
    pass


def _run_docker(args):
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except FileNotFoundError as exc:
        raise DockerClientError('Docker CLI not found. Please install docker client.') from exc
    except Exception as exc:
        raise DockerClientError(f'Failed to execute docker command: {exc}') from exc

    if result.returncode != 0:
        err = (result.stderr or result.stdout or '').strip()
        raise DockerClientError(f'Docker command failed: {err}')
    return result.stdout


def _parse_json_lines(output):
    items = []
    for line in (output or '').splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            items.append({'raw': line})
    return items


def list_containers():
    output = _run_docker(['docker', 'ps', '-a', '--format', '{{json .}}'])
    rows = _parse_json_lines(output)
    result = []
    for row in rows:
        result.append(
            {
                'id': row.get('ID', ''),
                'name': row.get('Names', ''),
                'image': row.get('Image', ''),
                'status': row.get('Status', ''),
                'ports': row.get('Ports', ''),
            }
        )
    return result


def list_images():
    output = _run_docker(['docker', 'images', '--format', '{{json .}}'])
    rows = _parse_json_lines(output)
    result = []
    for row in rows:
        result.append(
            {
                'repository': row.get('Repository', ''),
                'tag': row.get('Tag', ''),
                'id': row.get('ID', ''),
                'size': row.get('Size', ''),
                'created': row.get('CreatedSince', ''),
            }
        )
    return result


def start_container(container_id):
    """启动容器"""
    _run_docker(['docker', 'start', container_id])
    return True


def stop_container(container_id):
    """停止容器"""
    _run_docker(['docker', 'stop', container_id])
    return True


def restart_container(container_id):
    """重启容器"""
    _run_docker(['docker', 'restart', container_id])
    return True
