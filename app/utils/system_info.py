import getpass
import os
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app, has_app_context


class SystemInfoError(RuntimeError):
    pass


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _normalize_allowed_roots(raw_roots):
    normalized = []
    for raw in raw_roots or []:
        text = (raw or '').strip()
        if not text:
            continue
        root = Path(text).expanduser()
        if not root.is_absolute():
            raise SystemInfoError(f'Invalid allowed root path: {text}')
        normalized.append(root.resolve(strict=False))
    if not normalized:
        raise SystemInfoError('No allowed directory roots configured.')
    return normalized


def _validate_directory_path(raw_path: str, allowed_roots):
    text = (raw_path or '').strip()
    if not text:
        raise SystemInfoError('Configured directory path cannot be empty.')

    candidate = Path(text).expanduser()
    if not candidate.is_absolute():
        raise SystemInfoError(f'Configured path must be absolute: {text}')
    if '..' in candidate.parts:
        raise SystemInfoError(f'Path traversal is not allowed: {text}')

    resolved = candidate.resolve(strict=False)
    if not any(_is_relative_to(resolved, root) for root in allowed_roots):
        raise SystemInfoError(f'Path is outside allowed roots: {text}')
    return resolved


def _format_timestamp(ts):
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _scan_directory(path: Path, max_entries: int = 5000):
    if not path.exists():
        return {
            'exists': False,
            'total_size_bytes': 0,
            'file_count': 0,
            'last_modified': None,
            'scan_errors': 0,
        }

    try:
        base_stat = path.stat()
        last_modified = base_stat.st_mtime
    except OSError:
        last_modified = None

    if path.is_file():
        size = 0
        count = 0
        scan_errors = 0
        try:
            stat_result = path.stat()
            size = int(stat_result.st_size)
            count = 1
            last_modified = stat_result.st_mtime
        except OSError:
            scan_errors = 1
        return {
            'exists': True,
            'total_size_bytes': size,
            'file_count': count,
            'last_modified': _format_timestamp(last_modified),
            'scan_errors': scan_errors,
        }

    total_size = 0
    file_count = 0
    scan_errors = 0
    scanned_entries = 0
    truncated = False

    def _on_error(_):
        nonlocal scan_errors
        scan_errors += 1

    for root, dir_names, file_names in os.walk(path, topdown=True, followlinks=False, onerror=_on_error):
        if scanned_entries >= max_entries:
            truncated = True
            break

        root_path = Path(root)
        for dir_name in dir_names:
            scanned_entries += 1
            if scanned_entries > max_entries:
                truncated = True
                dir_names.clear()
                break
            dir_path = root_path / dir_name
            try:
                stat_result = dir_path.stat()
                if last_modified is None or stat_result.st_mtime > last_modified:
                    last_modified = stat_result.st_mtime
            except OSError:
                scan_errors += 1

        for file_name in file_names:
            scanned_entries += 1
            if scanned_entries > max_entries:
                truncated = True
                break
            file_path = root_path / file_name
            try:
                stat_result = file_path.stat()
                total_size += int(stat_result.st_size)
                file_count += 1
                if last_modified is None or stat_result.st_mtime > last_modified:
                    last_modified = stat_result.st_mtime
            except OSError:
                scan_errors += 1

        if truncated:
            break

    return {
        'exists': True,
        'total_size_bytes': total_size,
        'file_count': file_count,
        'last_modified': _format_timestamp(last_modified),
        'scan_errors': scan_errors,
        'truncated': truncated,
        'scanned_entries': scanned_entries,
    }


def get_directory_health_snapshot(configured_paths=None, allowed_roots=None, max_entries=None):
    if configured_paths is None or allowed_roots is None:
        if not has_app_context():
            raise SystemInfoError('Application context is required.')
        configured_paths = configured_paths or current_app.config.get('DIRECTORY_HEALTH_PATHS', [])
        allowed_roots = allowed_roots or current_app.config.get('DIRECTORY_HEALTH_ALLOWED_ROOTS', [])
        max_entries = max_entries or int(current_app.config.get('DIRECTORY_HEALTH_MAX_ENTRIES', 5000))
    else:
        max_entries = max_entries or 5000

    roots = _normalize_allowed_roots(allowed_roots)
    directories = []

    for raw_path in configured_paths:
        item = {
            'configured_path': raw_path,
            'path': None,
            'valid': False,
            'exists': False,
            'total_size_bytes': 0,
            'file_count': 0,
            'last_modified': None,
            'scan_errors': 0,
            'error': None,
        }

        try:
            resolved_path = _validate_directory_path(raw_path, roots)
            item['path'] = str(resolved_path)
            item['valid'] = True
            item.update(_scan_directory(resolved_path, max_entries=max_entries))
        except SystemInfoError as exc:
            item['error'] = str(exc)
        directories.append(item)

    return {
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'directories': directories,
    }


def list_system_users():
    users = []
    if os.name != 'nt':
        try:
            import pwd  # pylint: disable=import-outside-toplevel
        except Exception as exc:  # pragma: no cover
            raise SystemInfoError(f'Unable to load user database: {exc}') from exc

        for item in pwd.getpwall():
            shell = item.pw_shell or ''
            users.append(
                {
                    'username': item.pw_name,
                    'uid': item.pw_uid,
                    'gid': item.pw_gid,
                    'home': item.pw_dir,
                    'shell': shell,
                }
            )
        return users

    try:
        username = getpass.getuser()
    except Exception:
        username = 'unknown'

    home = str(Path.home())
    return [
        {
            'username': username,
            'uid': '-',
            'gid': '-',
            'home': home,
            'shell': os.environ.get('ComSpec', 'cmd.exe'),
        }
    ]
