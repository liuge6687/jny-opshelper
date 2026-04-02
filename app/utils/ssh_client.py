import io
import json
from datetime import datetime, timezone


def _load_paramiko():
    try:
        import paramiko
    except Exception as exc:
        raise RuntimeError('未安装 paramiko，无法执行 SSH 操作。') from exc
    return paramiko


def _load_private_key(paramiko, private_key_text, passphrase=None):
    key_text = (private_key_text or '').strip()
    if not key_text:
        return None

    password = (passphrase or '').strip() or None
    for key_cls in (
        getattr(paramiko, 'RSAKey', None),
        getattr(paramiko, 'Ed25519Key', None),
        getattr(paramiko, 'ECDSAKey', None),
        getattr(paramiko, 'DSSKey', None),
    ):
        if key_cls is None:
            continue
        try:
            return key_cls.from_private_key(io.StringIO(key_text), password=password)
        except Exception:
            continue
    raise ValueError('无法解析 SSH 私钥，请检查密钥格式或口令。')


def _build_connect_kwargs(host, timeout=5):
    if not getattr(host, 'username', None):
        raise ValueError('未配置登录用户。')

    connect_kwargs = {
        'hostname': host.hostname,
        'port': int(host.port or 22),
        'username': host.username,
        'timeout': timeout,
        'banner_timeout': timeout,
        'auth_timeout': timeout,
        'look_for_keys': False,
        'allow_agent': False,
    }

    auth_type = (getattr(host, 'auth_type', '') or 'password').strip().lower()
    if auth_type == 'key':
        paramiko = _load_paramiko()
        pkey = _load_private_key(paramiko, host.ssh_private_key, host.ssh_passphrase)
        if pkey is None:
            raise ValueError('未配置 SSH 私钥。')
        connect_kwargs['pkey'] = pkey
    else:
        password = host.ssh_password
        if not password:
            raise ValueError('未配置 SSH 密码。')
        connect_kwargs['password'] = password

    return connect_kwargs


def _open_ssh_client(host, timeout=5):
    paramiko = _load_paramiko()
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kwargs = _build_connect_kwargs(host, timeout=timeout)
    client.connect(**connect_kwargs)
    return client


def test_ssh_connection(host, timeout=5):
    started = datetime.now(timezone.utc)
    try:
        client = _open_ssh_client(host, timeout=timeout)
    except Exception as exc:
        return {'ok': False, 'error': str(exc), 'message': str(exc)}

    try:
        finished = datetime.now(timezone.utc)
        latency_ms = int((finished - started).total_seconds() * 1000)
        return {
            'ok': True,
            'latency_ms': latency_ms,
            'message': f'SSH connected to {host.hostname}:{host.port}',
        }
    finally:
        try:
            client.close()
        except Exception:
            pass


def execute_command(host, command, timeout=8):
    try:
        client = _open_ssh_client(host, timeout=timeout)
    except Exception as exc:
        return {'ok': False, 'error': str(exc), 'stdout': '', 'stderr': ''}

    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        if stdin:
            try:
                stdin.close()
            except Exception:
                pass
        exit_status = stdout.channel.recv_exit_status()
        stdout_text = stdout.read().decode('utf-8', errors='replace')
        stderr_text = stderr.read().decode('utf-8', errors='replace')
        return {
            'ok': exit_status == 0,
            'exit_status': exit_status,
            'stdout': stdout_text,
            'stderr': stderr_text,
            'error': stderr_text.strip() if exit_status != 0 else '',
        }
    except Exception as exc:
        return {'ok': False, 'error': str(exc), 'stdout': '', 'stderr': ''}
    finally:
        try:
            client.close()
        except Exception:
            pass


def _linux_metrics_command():
    return r"""sh -lc '
read cpu user nice system idle iowait irq softirq steal guest guest_nice < /proc/stat
total1=$((user+nice+system+idle+iowait+irq+softirq+steal))
idle1=$((idle+iowait))
sleep 0.3
read cpu user nice system idle iowait irq softirq steal guest guest_nice < /proc/stat
total2=$((user+nice+system+idle+iowait+irq+softirq+steal))
idle2=$((idle+iowait))
cpu_pct=$(awk -v t1="$total1" -v t2="$total2" -v i1="$idle1" -v i2="$idle2" "BEGIN { if ((t2-t1) <= 0) print 0; else printf \"%.1f\", (1 - (i2-i1)/(t2-t1))*100 }")
mem_total=$(awk "/MemTotal:/ {print \$2}" /proc/meminfo)
mem_avail=$(awk "/MemAvailable:/ {print \$2}" /proc/meminfo)
mem_pct=$(awk -v total="$mem_total" -v avail="$mem_avail" "BEGIN { if (total <= 0) print 0; else printf \"%.1f\", (total-avail)/total*100 }")
mem_used_mb=$(awk -v total="$mem_total" -v avail="$mem_avail" "BEGIN { printf \"%.1f\", (total-avail)/1024 }")
mem_total_mb=$(awk -v total="$mem_total" "BEGIN { printf \"%.1f\", total/1024 }")
disk_pct=$(df -P / | awk "NR==2 {gsub(\"%\",\"\",\$5); print \$5}")
disk_used=$(df -P -B1 / | awk "NR==2 {print \$3}")
disk_total=$(df -P -B1 / | awk "NR==2 {print \$2}")
hostname_value=$(hostname 2>/dev/null || echo unknown)
printf "{\"cpu\":%s,\"memory\":%s,\"memory_used_mb\":%s,\"memory_total_mb\":%s,\"disk\":%s,\"disk_used_bytes\":%s,\"disk_total_bytes\":%s,\"hostname\":\"%s\"}\n" "$cpu_pct" "$mem_pct" "$mem_used_mb" "$mem_total_mb" "$disk_pct" "${disk_used:-0}" "${disk_total:-0}" "$hostname_value"
'"""


def get_linux_host_metrics(host, timeout=8):
    started = datetime.now(timezone.utc)
    result = execute_command(host, _linux_metrics_command(), timeout=timeout)
    if not result.get('ok'):
        return {
            'ok': False,
            'error': result.get('error') or result.get('stderr') or 'remote command failed',
            'checked_at': datetime.now(timezone.utc).isoformat(),
        }

    raw = (result.get('stdout') or '').strip()
    if not raw:
        return {
            'ok': False,
            'error': '未获取到远程主机指标输出。',
            'checked_at': datetime.now(timezone.utc).isoformat(),
        }

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {
            'ok': False,
            'error': f'远程指标解析失败: {exc}',
            'raw_output': raw[:500],
            'checked_at': datetime.now(timezone.utc).isoformat(),
        }

    finished = datetime.now(timezone.utc)
    latency_ms = int((finished - started).total_seconds() * 1000)
    return {
        'ok': True,
        'checked_at': finished.isoformat(),
        'latency_ms': latency_ms,
        'metrics': {
            'cpu': float(payload.get('cpu') or 0),
            'memory': float(payload.get('memory') or 0),
            'memory_used_mb': float(payload.get('memory_used_mb') or 0),
            'memory_total_mb': float(payload.get('memory_total_mb') or 0),
            'disk': float(payload.get('disk') or 0),
            'disk_used_bytes': int(float(payload.get('disk_used_bytes') or 0)),
            'disk_total_bytes': int(float(payload.get('disk_total_bytes') or 0)),
            'remote_hostname': payload.get('hostname') or host.hostname,
        },
    }
