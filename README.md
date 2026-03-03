# Web Ops Helper (Flask + Kubernetes)

面向运维初学者的 Web 运维平台，提供 Kubernetes 资源管理、系统监控、受限终端和审计能力。

## 核心能力

- Kubernetes 资源管理（Pods / Services / ConfigMaps / Ingresses）
- 新手防误操作：操作指引、命令提示、高风险二次确认
- 多角色权限：`admin` / `operator` / `viewer`
- 实时监控：CPU、内存、磁盘、网络趋势 + 告警闭环
- 告警生命周期：`firing -> acknowledged -> resolved`
- 终端安全执行：命令白名单 + 关键字拦截 + 审计日志

## 技术指标（默认目标）

- 并发场景：50 并发用户
  - 30 人监控大盘（3 秒刷新）
  - 10 人 K8s 查询
  - 5 人 K8s 变更操作
  - 5 人受限终端操作
- 监控留存：`METRICS_RETENTION_DAYS` 默认 30 天
- 审计留存：`AUDIT_LOG_RETENTION_DAYS` 默认 180 天
- 应用日志留存：`APP_LOG_RETENTION_DAYS` 默认 90 天

## 快速启动

1. `python -m venv .venv`
2. `.venv\\Scripts\\activate`
3. `pip install -r requirements.txt`
4. `flask --app run.py run`

## 数据库配置（推荐 MySQL）

生产建议使用 MySQL（稳定性和扩展性更好），本地开发可自动回退 SQLite。

### MySQL 环境变量

```powershell
$env:MYSQL_HOST = "127.0.0.1"
$env:MYSQL_PORT = "3306"
$env:MYSQL_USER = "root"
$env:MYSQL_PASSWORD = "your-password"
$env:MYSQL_DATABASE = "flask_ops"
```

或直接使用：

```powershell
$env:DATABASE_URL = "mysql+pymysql://root:password@127.0.0.1:3306/flask_ops?charset=utf8mb4"
```

## Kubernetes 接入

```powershell
$env:K8S_API_SERVER = "https://10.0.0.100:6443"
$env:K8S_TOKEN = "<your-service-account-token>"
$env:K8S_CA_CERT = "C:\\path\\to\\ca.crt"   # optional
$env:K8S_VERIFY_SSL = "true"                 # true/false
$env:K8S_DEFAULT_NAMESPACE = "default"
flask --app run.py run
```

未配置上述变量时，系统会尝试本地 kubeconfig 或集群内配置。

## 默认角色权限

- `admin`：全量管理权限（含审计与高危操作）
- `operator`：运维操作权限（不含管理员级高危集群权限）
- `viewer`：只读权限

首次注册用户会自动授予 `admin`。

## Recent Enhancements (2026-03)

- RBAC audit dashboard: `/audit/dashboard`
- Audit analytics APIs:
  - `/audit/api/stats`
  - `/audit/api/stats/timeseries`
  - `/audit/api/stats/failures`
- Ops job workflow APIs:
  - `POST /jobs/run`
  - `POST /jobs/schedule`
  - `GET /jobs/history`
  - `GET /jobs/<id>`
- Health and runtime metrics:
  - `/health/live`
  - `/health/ready`
  - `/metrics/summary`
