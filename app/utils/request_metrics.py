from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock


_samples = deque(maxlen=5000)
_lock = Lock()


def _quantile(values, q):
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int((len(ordered) - 1) * q)
    return float(ordered[idx])


def record_request_metric(path, method, status_code, duration_ms):
    sample = {
        'path': path,
        'method': method,
        'status_code': int(status_code),
        'duration_ms': float(duration_ms),
        'timestamp': datetime.now(timezone.utc),
    }
    with _lock:
        _samples.append(sample)


def summarize_request_metrics(window_minutes=60, top_n=10):
    safe_window = max(1, min(int(window_minutes or 60), 24 * 60))
    safe_top_n = max(1, min(int(top_n or 10), 50))
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=safe_window)

    with _lock:
        items = [sample for sample in list(_samples) if sample['timestamp'] >= cutoff]

    durations = [item['duration_ms'] for item in items]
    total = len(items)
    error_count = sum(1 for item in items if item['status_code'] >= 400)

    path_stats = defaultdict(lambda: {'count': 0, 'error_count': 0, 'durations': []})
    for item in items:
        key = f"{item['method']} {item['path']}"
        path_stats[key]['count'] += 1
        path_stats[key]['durations'].append(item['duration_ms'])
        if item['status_code'] >= 400:
            path_stats[key]['error_count'] += 1

    top_paths = []
    for key, stats in sorted(path_stats.items(), key=lambda pair: pair[1]['count'], reverse=True)[:safe_top_n]:
        count = stats['count']
        top_paths.append(
            {
                'endpoint': key,
                'count': count,
                'error_count': stats['error_count'],
                'error_rate': round((stats['error_count'] / count) if count else 0.0, 4),
                'avg_ms': round(sum(stats['durations']) / count if count else 0.0, 2),
                'p95_ms': round(_quantile(stats['durations'], 0.95), 2),
                'p99_ms': round(_quantile(stats['durations'], 0.99), 2),
            }
        )

    return {
        'window_minutes': safe_window,
        'sample_count': total,
        'error_count': error_count,
        'error_rate': round((error_count / total) if total else 0.0, 4),
        'avg_ms': round(sum(durations) / total if total else 0.0, 2),
        'p50_ms': round(_quantile(durations, 0.50), 2),
        'p95_ms': round(_quantile(durations, 0.95), 2),
        'p99_ms': round(_quantile(durations, 0.99), 2),
        'top_paths': top_paths,
        'generated_at': datetime.now(timezone.utc).isoformat(),
    }
