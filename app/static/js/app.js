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

function pushPoint(series, value) {
  series.push(value);
  if (series.length > MAX_POINTS) {
    series.shift();
  }
}

function updateStatusBadge(state, text) {
  const badge = document.getElementById('monitorStatusBadge');
  if (!badge) return;
  badge.className = 'badge';
  if (state === 'ok') {
    badge.classList.add('text-bg-success');
  } else if (state === 'warn') {
    badge.classList.add('text-bg-warning');
  } else {
    badge.classList.add('text-bg-secondary');
  }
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
  if (safeValue >= 90) {
    el.classList.add('bg-danger');
  } else if (safeValue >= 75) {
    el.classList.add('bg-warning');
  } else {
    el.classList.add('bg-success');
  }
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
  let label;
  if (useMetricTimestamp && metricTimestamp) {
    label = new Date(metricTimestamp).toLocaleTimeString([], { hour12: false });
  } else {
    label = new Date().toLocaleTimeString([], { hour12: false });
  }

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
  if (document.getElementById('cpu')) document.getElementById('cpu').textContent = Number(metrics.cpu || 0).toFixed(1);
  if (document.getElementById('mem')) document.getElementById('mem').textContent = Number(metrics.memory || 0).toFixed(1);
  if (document.getElementById('disk')) document.getElementById('disk').textContent = Number(metrics.disk || 0).toFixed(1);

  updateGauge('cpu-gauge', metrics.cpu);
  updateGauge('mem-gauge', metrics.memory);
  updateGauge('disk-gauge', metrics.disk);

  const netEl = document.getElementById('net');
  if (netEl) {
    const sent = formatBytes(netRate.sentRate);
    const recv = formatBytes(netRate.recvRate);
    netEl.textContent = `${sent}/s / ${recv}/s`;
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
    listEl.textContent = '暂无活跃告警';
    return;
  }

  const lines = active.slice(0, 6).map((item) => {
    const level = item.level || 'info';
    const title = item.title || 'Alert';
    const value = item.metric_value != null ? ` (${item.metric_value})` : '';
    return `<div class="mb-1"><span class="badge text-bg-${level === 'critical' ? 'danger' : level === 'warning' ? 'warning' : 'info'}">${level}</span> ${title}${value}</div>`;
  });
  listEl.innerHTML = lines.join('');
}

async function fetchAlerts() {
  if (!window.APP_ALERTS_ENDPOINT) return;
  try {
    const res = await fetch(window.APP_ALERTS_ENDPOINT, { cache: 'no-store' });
    if (!res.ok) throw new Error(`alert status ${res.status}`);
    const payload = await res.json();
    renderAlerts(payload);
  } catch (err) {
    // Ignore alert panel errors to avoid blocking core metrics refresh.
  }
}

async function fetchHistory() {
  if (!window.APP_HISTORY_ENDPOINT) return;
  try {
    const res = await fetch(`${window.APP_HISTORY_ENDPOINT}?minutes=60&limit=120`, { cache: 'no-store' });
    if (!res.ok) return;
    const payload = await res.json();
    const points = payload?.points || [];

    points.forEach((p) => {
      const metrics = {
        cpu: Number(p.cpu || 0),
        memory: Number(p.memory || 0),
        disk: Number(p.disk || 0),
        net_sent: Number(p.net_sent || 0),
        net_recv: Number(p.net_recv || 0),
      };
      const netRate = computeNetworkRate(metrics);
      addPoint(metrics, netRate, true, p.timestamp);
    });
    refreshChartData();
  } catch (err) {
    // Ignore history loading errors.
  }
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
    if (!res.ok) {
      throw new Error(`metrics status ${res.status}`);
    }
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
  } catch (err) {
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
}

function startMonitorLoop() {
  if (!window.APP_METRICS_ENDPOINT) return;
  initCharts();
  bindActions();
  fetchHistory().finally(() => {
    scheduleNextPoll(true);
  });
}

startMonitorLoop();
