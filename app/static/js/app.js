const MAX_POINTS = 120;
const labels = [];
const cpuData = [];
const memoryData = [];
const diskData = [];
const netSentData = [];
const netRecvData = [];

const BASE_REFRESH_INTERVAL_MS = 3000;
const MAX_REFRESH_INTERVAL_MS = 30000;

let overviewChart = null;
let networkChart = null;
let lastNetworkSnapshot = null;
let failureCount = 0;
let nextTimer = null;
let managedHosts = [];
let selectedManagedHostId = null;

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(1)} ${units[idx]}`;
}

function formatDateTime(value) {
  if (!value) return '-';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString([], { hour12: false });
}

function pushPoint(series, value) {
  series.push(value);
  if (series.length > MAX_POINTS) series.shift();
}

function updateStatusBadge(state, text) {
  const badge = document.getElementById('monitorStatusBadge');
  if (!badge) return;
  badge.className = 'badge';
  if (state === 'ok') badge.classList.add('text-bg-success');
  else if (state === 'warn') badge.classList.add('text-bg-warning');
  else badge.classList.add('text-bg-secondary');
  badge.textContent = text;
}

function setLastUpdateTime() {
  const el = document.getElementById('monitorLastUpdate');
  if (!el) return;
  const now = new Date().toLocaleTimeString([], { hour12: false });
  el.textContent = `最后更新时间: ${now}`;
}

function showRefreshError(show) {
  const el = document.getElementById('metricsErrorBanner');
  if (!el) return;
  if (show) el.classList.remove('d-none');
  else el.classList.add('d-none');
}

function updateGauge(id, value) {
  const el = document.getElementById(id);
  if (!el) return;
  const safeValue = Math.max(0, Math.min(100, Number(value || 0)));
  el.style.width = `${safeValue}%`;
  el.classList.remove('bg-success', 'bg-warning', 'bg-danger');
  if (safeValue >= 90) el.classList.add('bg-danger');
  else if (safeValue >= 75) el.classList.add('bg-warning');
  else el.classList.add('bg-success');
}

function initCharts() {
  if (!window.Chart) return;

  const overviewCanvas = document.getElementById('overview-chart');
  if (overviewCanvas && !overviewChart) {
    overviewChart = new Chart(overviewCanvas, {
      type: 'line',
      data: {
        labels: [],
        datasets: [
          { label: 'CPU %', borderColor: '#0d6efd', data: [], tension: 0.2 },
          { label: 'Memory %', borderColor: '#198754', data: [], tension: 0.2 },
          { label: 'Disk %', borderColor: '#ffc107', data: [], tension: 0.2 },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: { y: { min: 0, max: 100 } },
      },
    });
  }

  const networkCanvas = document.getElementById('network-chart');
  if (networkCanvas && !networkChart) {
    networkChart = new Chart(networkCanvas, {
      type: 'line',
      data: {
        labels: [],
        datasets: [
          { label: 'Sent B/s', borderColor: '#6f42c1', data: [], tension: 0.2 },
          { label: 'Recv B/s', borderColor: '#dc3545', data: [], tension: 0.2 },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
      },
    });
  }
}

function computeNetworkRate(metrics) {
  const now = Date.now();
  const current = {
    sent: Number(metrics.net_sent || 0),
    recv: Number(metrics.net_recv || 0),
    ts: now,
  };

  let sentRate = 0;
  let recvRate = 0;
  if (lastNetworkSnapshot) {
    const dt = (current.ts - lastNetworkSnapshot.ts) / 1000;
    if (dt > 0) {
      sentRate = Math.max(0, (current.sent - lastNetworkSnapshot.sent) / dt);
      recvRate = Math.max(0, (current.recv - lastNetworkSnapshot.recv) / dt);
    }
  }

  lastNetworkSnapshot = current;
  return { sentRate, recvRate };
}

function addPoint(metrics, netRate, useMetricTimestamp = false, metricTimestamp = null) {
  const label = useMetricTimestamp && metricTimestamp
    ? new Date(metricTimestamp).toLocaleTimeString([], { hour12: false })
    : new Date().toLocaleTimeString([], { hour12: false });

  labels.push(label);
  if (labels.length > MAX_POINTS) labels.shift();

  pushPoint(cpuData, Number(metrics.cpu || 0));
  pushPoint(memoryData, Number(metrics.memory || 0));
  pushPoint(diskData, Number(metrics.disk || 0));
  pushPoint(netSentData, Number(netRate.sentRate || 0));
  pushPoint(netRecvData, Number(netRate.recvRate || 0));
}

function refreshChartData() {
  if (overviewChart) {
    overviewChart.data.labels = [...labels];
    overviewChart.data.datasets[0].data = [...cpuData];
    overviewChart.data.datasets[1].data = [...memoryData];
    overviewChart.data.datasets[2].data = [...diskData];
    overviewChart.update('none');
  }

  if (networkChart) {
    networkChart.data.labels = [...labels];
    networkChart.data.datasets[0].data = [...netSentData];
    networkChart.data.datasets[1].data = [...netRecvData];
    networkChart.update('none');
  }
}

function updateMetricCards(metrics, netRate) {
  const cpuEl = document.getElementById('cpu');
  const memEl = document.getElementById('mem');
  const diskEl = document.getElementById('disk');
  if (cpuEl) cpuEl.textContent = Number(metrics.cpu || 0).toFixed(1);
  if (memEl) memEl.textContent = Number(metrics.memory || 0).toFixed(1);
  if (diskEl) diskEl.textContent = Number(metrics.disk || 0).toFixed(1);

  updateGauge('cpu-gauge', metrics.cpu);
  updateGauge('mem-gauge', metrics.memory);
  updateGauge('disk-gauge', metrics.disk);

  const netEl = document.getElementById('net');
  if (netEl) {
    netEl.textContent = `${formatBytes(netRate.sentRate)}/s / ${formatBytes(netRate.recvRate)}/s`;
  }
}

function renderAlerts(payload) {
  const stats = payload?.stats || {};
  const active = payload?.active || [];

  const firingEl = document.getElementById('alert-firing');
  const ackEl = document.getElementById('alert-ack');
  const todayEl = document.getElementById('alert-today');
  if (firingEl) firingEl.textContent = String(stats.firing || 0);
  if (ackEl) ackEl.textContent = String(stats.acknowledged || 0);
  if (todayEl) todayEl.textContent = String(stats.today || 0);

  const listEl = document.getElementById('active-alerts');
  if (!listEl) return;
  if (!active.length) {
    listEl.innerHTML = '<div class="monitor-empty-note">暂无活跃告警</div>';
    return;
  }

  listEl.innerHTML = active.slice(0, 6).map((item) => {
    const level = item.level || 'info';
    const title = escapeHtml(item.title || 'Alert');
    const target = escapeHtml(item.target || 'system');
    const status = escapeHtml(item.status || '-');
    const value = item.metric_value != null ? Number(item.metric_value).toFixed(1) : '-';
    const firedAt = escapeHtml(formatDateTime(item.fired_at));
    const badgeType = level === 'critical' ? 'danger' : level === 'warning' ? 'warning' : 'info';
    return `
      <div class="monitor-alert-item is-${escapeHtml(level)}">
        <div class="monitor-alert-main">
          <div class="monitor-alert-title">${title}</div>
          <span class="badge text-bg-${badgeType}">${escapeHtml(level)}</span>
        </div>
        <div class="monitor-alert-meta">
          <span>目标 ${target}</span>
          <span>状态 ${status}</span>
          <span>指标值 ${value}</span>
          <span>触发于 ${firedAt}</span>
        </div>
      </div>
    `;
  }).join('');
}

function updateManagedHostSummary(items) {
  const total = items.length;
  const active = items.filter((item) => item.is_active).length;
  const online = items.filter((item) => item.is_active && item.status === 'online').length;
  const offline = items.filter((item) => item.is_active && item.status === 'offline').length;

  const totalEl = document.getElementById('managedHostTotal');
  const activeEl = document.getElementById('managedHostActive');
  const onlineEl = document.getElementById('managedHostOnline');
  const offlineEl = document.getElementById('managedHostOffline');
  const summaryEl = document.getElementById('managedHostSummaryText');

  if (totalEl) totalEl.textContent = String(total);
  if (activeEl) activeEl.textContent = String(active);
  if (onlineEl) onlineEl.textContent = String(online);
  if (offlineEl) offlineEl.textContent = String(offline);
  if (summaryEl) {
    summaryEl.textContent = total
      ? `已纳管 ${total} 台主机，其中启用 ${active} 台，在线 ${online} 台，离线 ${offline} 台。`
      : '尚未获取主机状态。';
  }
}

function renderManagedHostSelect(items) {
  const selectEl = document.getElementById('managedHostSelect');
  const emptyEl = document.getElementById('managedHostEmpty');
  const panelEl = document.getElementById('managedHostPanel');
  if (!selectEl) return;

  selectEl.innerHTML = '';
  if (!items.length) {
    const option = document.createElement('option');
    option.value = '';
    option.textContent = '暂无主机';
    selectEl.appendChild(option);
    selectEl.disabled = true;
    if (emptyEl) emptyEl.classList.remove('d-none');
    if (panelEl) panelEl.classList.add('d-none');
    return;
  }

  selectEl.disabled = false;
  if (emptyEl) emptyEl.classList.add('d-none');

  items.forEach((item) => {
    const option = document.createElement('option');
    option.value = String(item.id);
    option.textContent = `${item.name} (${item.hostname})`;
    selectEl.appendChild(option);
  });

  if (!selectedManagedHostId || !items.some((item) => String(item.id) === String(selectedManagedHostId))) {
    selectedManagedHostId = items[0].id;
  }
  selectEl.value = String(selectedManagedHostId);
}

function renderManagedHostDetail(item) {
  const panelEl = document.getElementById('managedHostPanel');
  if (!panelEl) return;
  if (!item) {
    panelEl.classList.add('d-none');
    return;
  }
  panelEl.classList.remove('d-none');

  const statusText = item.is_active ? item.status || '-' : 'disabled';
  const latencyText = item.last_latency_ms != null ? `${item.last_latency_ms} ms` : '-';

  const nameEl = document.getElementById('managedHostName');
  const envEl = document.getElementById('managedHostEnvironment');
  const statusEl = document.getElementById('managedHostStatus');
  const addressEl = document.getElementById('managedHostAddress');
  const checkedAtEl = document.getElementById('managedHostCheckedAt');
  const tagsEl = document.getElementById('managedHostTags');
  const descriptionEl = document.getElementById('managedHostDescription');
  const errorEl = document.getElementById('managedHostError');

  if (nameEl) nameEl.textContent = item.name || '-';
  if (envEl) envEl.textContent = item.environment ? `环境: ${item.environment}` : '环境: -';
  if (statusEl) {
    const badgeClass = !item.is_active
      ? 'stopped'
      : item.status === 'online'
        ? 'healthy'
        : item.status === 'maintenance'
          ? 'pending'
          : 'unhealthy';
    statusEl.innerHTML = `<span class="badge-status ${badgeClass}">${statusText}</span><span class="small text-muted ms-2">${latencyText}</span>`;
  }
  if (addressEl) {
    const remoteName = item.remote_hostname && item.remote_hostname !== item.hostname ? ` / ${item.remote_hostname}` : '';
    addressEl.textContent = `${item.hostname || '-'}:${item.port || '-'}${remoteName}`;
  }
  if (checkedAtEl) checkedAtEl.textContent = formatDateTime(item.last_check_at);
  if (tagsEl) tagsEl.textContent = item.tags || '-';
  if (descriptionEl) descriptionEl.textContent = item.description || '-';
  if (errorEl) errorEl.textContent = item.last_error || '-';
}

function setRemoteMetricsError(message) {
  const errorEl = document.getElementById('remoteMetricsError');
  if (!errorEl) return;
  if (!message) {
    errorEl.classList.add('d-none');
    errorEl.textContent = '';
    return;
  }
  errorEl.classList.remove('d-none');
  errorEl.textContent = message;
}

function renderRemoteMetrics(metrics, checkedAt) {
  const cpuEl = document.getElementById('remoteCpu');
  const memEl = document.getElementById('remoteMem');
  const diskEl = document.getElementById('remoteDisk');
  const memDetailEl = document.getElementById('remoteMemDetail');
  const diskDetailEl = document.getElementById('remoteDiskDetail');
  const checkedAtEl = document.getElementById('remoteMetricsCheckedAt');

  if (!metrics) {
    if (cpuEl) cpuEl.textContent = '-';
    if (memEl) memEl.textContent = '-';
    if (diskEl) diskEl.textContent = '-';
    if (memDetailEl) memDetailEl.textContent = '-';
    if (diskDetailEl) diskDetailEl.textContent = '-';
    if (checkedAtEl) checkedAtEl.textContent = '最后采集: --';
    updateGauge('remote-cpu-gauge', 0);
    updateGauge('remote-mem-gauge', 0);
    updateGauge('remote-disk-gauge', 0);
    return;
  }

  if (cpuEl) cpuEl.textContent = Number(metrics.cpu || 0).toFixed(1);
  if (memEl) memEl.textContent = Number(metrics.memory || 0).toFixed(1);
  if (diskEl) diskEl.textContent = Number(metrics.disk || 0).toFixed(1);
  if (memDetailEl) memDetailEl.textContent = `${Number(metrics.memory_used_mb || 0).toFixed(1)} / ${Number(metrics.memory_total_mb || 0).toFixed(1)} MB`;
  if (diskDetailEl) diskDetailEl.textContent = `${formatBytes(metrics.disk_used_bytes || 0)} / ${formatBytes(metrics.disk_total_bytes || 0)}`;
  if (checkedAtEl) checkedAtEl.textContent = `最后采集: ${formatDateTime(checkedAt)}`;

  updateGauge('remote-cpu-gauge', metrics.cpu);
  updateGauge('remote-mem-gauge', metrics.memory);
  updateGauge('remote-disk-gauge', metrics.disk);
}

async function fetchManagedHostDetail(hostId) {
  if (!window.APP_MANAGED_HOSTS_ENDPOINT || !hostId) return;
  try {
    const res = await fetch(`${window.APP_MANAGED_HOSTS_ENDPOINT}/${hostId}`, { cache: 'no-store' });
    if (!res.ok) throw new Error(`host detail status ${res.status}`);
    const payload = await res.json();
    renderManagedHostDetail(payload?.item || null);
  } catch (_err) {
    renderManagedHostDetail(null);
  }
}

async function fetchManagedHostMetrics(hostId) {
  if (!window.APP_MANAGED_HOSTS_ENDPOINT || !hostId) {
    renderRemoteMetrics(null, null);
    return;
  }
  try {
    const res = await fetch(`${window.APP_MANAGED_HOSTS_ENDPOINT}/${hostId}/metrics`, { cache: 'no-store' });
    const payload = await res.json();
    if (!res.ok || !payload.ok) {
      throw new Error(payload?.error || payload?.message || `host metrics status ${res.status}`);
    }
    setRemoteMetricsError('');
    renderRemoteMetrics(payload.metrics || null, payload.checked_at);
    if (payload.host) renderManagedHostDetail(payload.host);
  } catch (err) {
    renderRemoteMetrics(null, null);
    setRemoteMetricsError(err.message || '远程主机指标获取失败。');
  }
}

async function fetchManagedHosts() {
  if (!window.APP_MANAGED_HOSTS_ENDPOINT) return;
  try {
    const res = await fetch(window.APP_MANAGED_HOSTS_ENDPOINT, { cache: 'no-store' });
    if (!res.ok) throw new Error(`host list status ${res.status}`);
    const payload = await res.json();
    managedHosts = payload?.items || [];
    updateManagedHostSummary(managedHosts);
    renderManagedHostSelect(managedHosts);
    if (managedHosts.length) {
      await fetchManagedHostDetail(selectedManagedHostId);
      await fetchManagedHostMetrics(selectedManagedHostId);
    } else {
      renderManagedHostDetail(null);
      renderRemoteMetrics(null, null);
    }
  } catch (_err) {
    updateManagedHostSummary([]);
    renderManagedHostDetail(null);
    renderRemoteMetrics(null, null);
  }
}

async function fetchAlerts() {
  if (!window.APP_ALERTS_ENDPOINT) return;
  try {
    const res = await fetch(window.APP_ALERTS_ENDPOINT, { cache: 'no-store' });
    if (!res.ok) throw new Error(`alert status ${res.status}`);
    const payload = await res.json();
    renderAlerts(payload);
  } catch (_err) {
    // Ignore alert panel errors.
  }
}

async function fetchHistory() {
  return Promise.resolve();
}

function nextDelay() {
  if (failureCount <= 0) return BASE_REFRESH_INTERVAL_MS;
  return Math.min(BASE_REFRESH_INTERVAL_MS * (2 ** failureCount), MAX_REFRESH_INTERVAL_MS);
}

function scheduleNextPoll(immediate = false) {
  if (nextTimer) {
    clearTimeout(nextTimer);
    nextTimer = null;
  }
  const delay = immediate ? 0 : nextDelay();
  nextTimer = setTimeout(refreshMetrics, delay);
}

async function refreshMetrics() {
  if (!window.APP_METRICS_ENDPOINT) return;

  try {
    const res = await fetch(window.APP_METRICS_ENDPOINT, { cache: 'no-store' });
    if (!res.ok) throw new Error(`metrics status ${res.status}`);
    const data = await res.json();
    const netRate = computeNetworkRate(data);

    updateMetricCards(data, netRate);
    addPoint(data, netRate);
    refreshChartData();
    setLastUpdateTime();

    failureCount = 0;
    showRefreshError(false);
    updateStatusBadge('ok', '数据状态: 正常');
    fetchAlerts();
    if (selectedManagedHostId) fetchManagedHostMetrics(selectedManagedHostId);
  } catch (_err) {
    failureCount += 1;
    showRefreshError(true);
    updateStatusBadge('warn', `数据状态: 异常，${Math.round(nextDelay() / 1000)}s后重试`);
  } finally {
    scheduleNextPoll();
  }
}

function bindActions() {
  const manual = document.getElementById('manualRefreshBtn');
  if (manual) {
    manual.addEventListener('click', () => {
      failureCount = 0;
      scheduleNextPoll(true);
    });
  }

  const managedHostSelect = document.getElementById('managedHostSelect');
  if (managedHostSelect) {
    managedHostSelect.addEventListener('change', async (event) => {
      selectedManagedHostId = event.target.value;
      await fetchManagedHostDetail(selectedManagedHostId);
      await fetchManagedHostMetrics(selectedManagedHostId);
    });
  }
}

function startMonitorLoop() {
  if (!window.APP_METRICS_ENDPOINT) return;
  initCharts();
  bindActions();
  fetchHistory().finally(() => {
    fetchManagedHosts().finally(() => {
      scheduleNextPoll(true);
    });
  });
}

startMonitorLoop();
