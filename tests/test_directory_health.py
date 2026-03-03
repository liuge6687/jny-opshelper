from pathlib import Path
import shutil
import uuid

from app.utils.system_info import get_directory_health_snapshot


def test_directory_health_collects_stats(app):
    root = Path(app.instance_path) / f'directory-health-{uuid.uuid4().hex}'
    root.mkdir(parents=True, exist_ok=True)
    try:
        (root / 'a.txt').write_text('hello', encoding='utf-8')
        subdir = root / 'sub'
        subdir.mkdir()
        (subdir / 'b.log').write_text('world', encoding='utf-8')

        with app.app_context():
            payload = get_directory_health_snapshot(
                configured_paths=[str(root)],
                allowed_roots=[str(root)],
            )
    finally:
        shutil.rmtree(root, ignore_errors=True)

    assert payload['directories'][0]['valid'] is True
    assert payload['directories'][0]['exists'] is True
    assert payload['directories'][0]['file_count'] == 2
    assert payload['directories'][0]['total_size_bytes'] >= 10
    assert payload['directories'][0]['last_modified'] is not None


def test_directory_health_rejects_traversal_like_path(app):
    root_anchor = Path.cwd().anchor or str(Path.cwd())
    traversal_path = str(Path(root_anchor) / 'tmp' / '..' / 'etc')
    with app.app_context():
        payload = get_directory_health_snapshot(
            configured_paths=[traversal_path],
            allowed_roots=[root_anchor],
        )

    assert payload['directories'][0]['valid'] is False
    assert payload['directories'][0]['error'] is not None
