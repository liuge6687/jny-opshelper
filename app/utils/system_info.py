import getpass
import os
from dataclasses import dataclass
from pathlib import Path


class SystemInfoError(RuntimeError):
    pass


@dataclass
class FilesystemEntry:
    path: str
    purpose: str
    examples: str


def get_filesystem_layout():
    roots = [
        FilesystemEntry('/', '系统根目录，所有路径的起点。', 'bin, etc, var, home'),
        FilesystemEntry('/etc', '系统配置目录。', 'nginx, ssh, systemd'),
        FilesystemEntry('/var', '可变数据目录，日志/缓存/运行时数据。', 'log, lib, tmp'),
        FilesystemEntry('/home', '普通用户主目录。', 'alice, bob'),
    ]

    # 在非 Linux 环境下给出兼容提示条目，便于本地开发时查看。
    if os.name == 'nt':
        roots.append(
            FilesystemEntry(
                'C:\\',
                'Windows 根目录（开发环境兼容展示）。',
                'Windows, Users, Program Files',
            )
        )

    return [entry.__dict__ for entry in roots]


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

    # Windows/非 Linux 退化展示当前用户，避免页面空白。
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
