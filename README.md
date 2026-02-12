# Web Ops Helper (Flask + Kubernetes)

## Quick start
1. `python -m venv .venv`
2. `.venv\Scripts\activate`
3. `pip install -r requirements.txt`
4. `flask --app run.py run`

## Database
- SQLite file is stored in `instance/app.db`
- Tables are created automatically at startup

## Admin account
- There is no built-in default admin password.
- The first registered user is promoted to `admin` automatically.

## Connect to remote Kubernetes (for example 10.0.0.100)

```powershell
$env:K8S_API_SERVER = "https://10.0.0.100:6443"
$env:K8S_TOKEN = "<your-service-account-token>"
$env:K8S_CA_CERT = "C:\path\to\ca.crt"   # optional
$env:K8S_VERIFY_SSL = "true"                     # true/false
$env:K8S_DEFAULT_NAMESPACE = "default"
flask --app run.py run
```

If these env vars are not set, the app tries local kubeconfig first, then in-cluster config.

## Features
- Chinese UI
- Monitoring charts (CPU, memory, disk, network throughput)
- K8s CRUD for Pod / Service / ConfigMap
- Web terminal command allowlist
- Audit log restricted to admin
