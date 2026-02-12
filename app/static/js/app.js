const MAX_POINTS = 20;
const labels = [];
const cpuData = [];
const memoryData = [];
const diskData = [];
const netSentData = [];
const netRecvData = [];

let overviewChart = null;
let networkChart = null;
let lastNetworkSnapshot = null;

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
          { label: 'Disk %', borderColor: '#ffc107', data: [], tension: 0.2 }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: { y: { min: 0, max: 100 } }
      }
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
          { label: 'Recv B/s', borderColor: '#dc3545', data: [], tension: 0.2 }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
      }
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

function updateCharts(metrics, netRate) {
  const label = new Date().toLocaleTimeString([], { hour12: false });
  labels.push(label);
  if (labels.length > MAX_POINTS) labels.shift();

  pushPoint(cpuData, Number(metrics.cpu || 0));
  pushPoint(memoryData, Number(metrics.memory || 0));
  pushPoint(diskData, Number(metrics.disk || 0));
  pushPoint(netSentData, Number(netRate.sentRate || 0));
  pushPoint(netRecvData, Number(netRate.recvRate || 0));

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

async function refreshMetrics() {
  if (!window.APP_METRICS_ENDPOINT) return;
  try {
    const res = await fetch(window.APP_METRICS_ENDPOINT);
    const data = await res.json();
    const netRate = computeNetworkRate(data);

    if (document.getElementById('cpu')) document.getElementById('cpu').textContent = Number(data.cpu || 0).toFixed(1);
    if (document.getElementById('mem')) document.getElementById('mem').textContent = Number(data.memory || 0).toFixed(1);
    if (document.getElementById('disk')) document.getElementById('disk').textContent = Number(data.disk || 0).toFixed(1);
    if (document.getElementById('net')) {
      const sent = formatBytes(netRate.sentRate);
      const recv = formatBytes(netRate.recvRate);
      document.getElementById('net').textContent = `${sent}/s / ${recv}/s`;
    }

    initCharts();
    updateCharts(data, netRate);
  } catch (e) {
    // ignore transient metric errors in UI
  }
}

setInterval(refreshMetrics, 3000);
refreshMetrics();
