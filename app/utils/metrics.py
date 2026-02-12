import psutil


def get_metrics():
    return {
        'cpu': psutil.cpu_percent(interval=0.3),
        'memory': psutil.virtual_memory().percent,
        'disk': psutil.disk_usage('/').percent,
        'net_sent': psutil.net_io_counters().bytes_sent,
        'net_recv': psutil.net_io_counters().bytes_recv,
    }
