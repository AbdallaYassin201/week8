const ZK = io({ transports: ['websocket', 'polling'], timeout: 20000 });
let timelineChart, severityChart;

// DOM Elements
const logTbody = document.getElementById('log-tbody');
const threatsList = document.getElementById('threats-list');
const wsStatus = document.getElementById('ws-status');
const toastContainer = document.getElementById('toast-container');
const manualLogRaw = document.getElementById('manual-log-raw');
const manualLogType = document.getElementById('manual-log-type');
const manualLogSource = document.getElementById('manual-log-source');
const manualLogDestination = document.getElementById('manual-log-destination');

// Connect to namespace
ZK.on('connect', () => {
    wsStatus.innerHTML = '<i class="fas fa-circle text-success"></i> Connected';
    fetchStats();
    loadCharts();
});

ZK.on('disconnect', () => {
    wsStatus.innerHTML = '<i class="fas fa-circle text-danger"></i> Disconnected';
    showMessage('Socket disconnected from server', 'danger');
});

ZK.on('connect_error', (error) => {
    wsStatus.innerHTML = '<i class="fas fa-circle text-warning"></i> Connect Error';
    showMessage('Socket connect_error: ' + error.message, 'danger');
    console.error('Socket connect_error:', error);
});

ZK.on('connect_timeout', () => {
    wsStatus.innerHTML = '<i class="fas fa-circle text-warning"></i> Connect Timeout';
    showMessage('Socket connect timeout', 'danger');
});

ZK.on('reconnect_failed', () => {
    wsStatus.innerHTML = '<i class="fas fa-circle text-warning"></i> Reconnect Failed';
    showMessage('Socket reconnect failed', 'danger');
});

ZK.on('new_log', appendLog);
ZK.on('threat_alert', (alert) => {
    showToast(alert);
    updateThreatStats();
    refreshTimelineChart();
});

function appendLog(log) {
    const row = `<tr>
        <td>${new Date(log.timestamp).toLocaleTimeString()}</td>
        <td>${log.source_ip}</td>
        <td><span class="badge bg-info">${log.event_type}</span></td>
        <td><span class="badge bg-${log.severity === 'high' ? 'danger' : log.severity === 'medium' ? 'warning' : 'success'}">${log.severity}</span></td>
        <td>${log.raw_message?.substring(0, 60) || ''}</td>
    </tr>`;
    logTbody.insertAdjacentHTML('afterbegin', row);
    if (logTbody.children.length > 100) logTbody.lastChild.remove();
    document.getElementById('total-logs').innerText = parseInt(document.getElementById('total-logs').innerText||0)+1;
}

function showMessage(message, type = 'info') {
    const toast = document.createElement('div');
    toast.className = `toast show align-items-center text-bg-${type === 'success' ? 'success' : type === 'danger' ? 'danger' : 'info'} border-0`;
    toast.innerHTML = `<div class="d-flex"><div class="toast-body">${message}</div><button class="btn-close btn-close-white me-2 m-auto" onclick="this.parentElement.parentElement.remove()"></button></div>`;
    toastContainer.appendChild(toast);
    setTimeout(() => toast.remove(), 5000);
}

function renderLogRows(logs) {
    logTbody.innerHTML = logs.map(log => `
        <tr>
            <td>${new Date(log.timestamp).toLocaleTimeString()}</td>
            <td>${log.source_ip}</td>
            <td><span class="badge bg-info">${log.event_type}</span></td>
            <td><span class="badge bg-${log.severity === 'high' ? 'danger' : log.severity === 'medium' ? 'warning' : 'success'}">${log.severity}</span></td>
            <td>${log.raw_message?.substring(0, 60) || ''}</td>
        </tr>
    `).join('');
}

async function fetchLogs(limit = 100) {
    try {
        const response = await fetch(`/api/logs/recent?limit=${limit}`);
        if (!response.ok) throw new Error('Unable to load logs');
        const logs = await response.json();
        renderLogRows(logs);
        document.getElementById('total-logs').innerText = logs.length;
    } catch (err) {
        showMessage('Failed to load logs: ' + err.message, 'danger');
    }
}

async function sendLog() {
    const rawMessage = manualLogRaw.value.trim();
    if (!rawMessage) {
        showMessage('Enter a raw log message before submitting.', 'danger');
        return;
    }

    const payload = {
        raw_message: rawMessage,
        log_type: manualLogType.value
    };
    if (manualLogSource.value.trim()) payload.source_ip = manualLogSource.value.trim();
    if (manualLogDestination.value.trim()) payload.destination_ip = manualLogDestination.value.trim();

    try {
        const response = await fetch('/api/ingest/log', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        if (!response.ok) {
            const errorData = await response.json().catch(() => ({}));
            throw new Error(errorData.error || 'Log submission failed');
        }
        showMessage('Log ingested successfully.', 'success');
        manualLogRaw.value = '';
        fetchLogs();
    } catch (err) {
        showMessage(err.message, 'danger');
    }
}

function showToast(alert) {
    const toast = document.createElement('div');
    toast.className = `toast show align-items-center text-bg-${alert.severity === 'critical' ? 'danger' : alert.severity === 'high' ? 'warning' : alert.severity === 'medium' ? 'info' : 'success'} border-0`;
    toast.innerHTML = `<div class="d-flex">
        <div class="toast-body"><strong>${alert.threat_type}</strong> from ${alert.source_ip}: ${alert.description}</div>
        <button class="btn-close me-2 m-auto" onclick="this.parentElement.parentElement.remove()"></button>
    </div>`;
    toastContainer.appendChild(toast);
    setTimeout(() => toast.remove(), 5000);
}

async function fetchStats() {
    const [threatResp, logs] = await Promise.all([
        fetch('/api/threats/stats').then(r => r.json()),
        fetch('/api/logs/recent?limit=100').then(r => r.json()),
    ]);
    document.getElementById('unresolved-threats').innerText = threatResp.total_unresolved || 0;
    document.getElementById('total-logs').innerText = logs.length;
    // Show total alerts (resolved + unresolved) as "Alerts Today"
    const totalAlerts = Object.values(threatResp.by_type || {}).reduce((a, b) => a + b, 0);
    document.getElementById('alerts-today').innerText = totalAlerts;
    document.getElementById('blacklisted-count').innerText = threatResp.by_type ? Object.keys(threatResp.by_type).length : 0;
}

function loadCharts() {
    const ctxTimeline = document.getElementById('timelineChart').getContext('2d');
    timelineChart = new Chart(ctxTimeline, {
        type: 'line',
        data: { labels: [], datasets: [
            { label: 'Events', borderColor: '#3b82f6', data: [] },
            { label: 'Threats', borderColor: '#ef4444', data: [] }
        ]},
        options: { responsive: true }
    });

    fetch('/api/threats/stats').then(r=>r.json()).then(data => {
        const sevCtx = document.getElementById('severityChart').getContext('2d');
        severityChart = new Chart(sevCtx, {
            type: 'doughnut',
            data: {
                labels: Object.keys(data.by_severity),
                datasets: [{ data: Object.values(data.by_severity), backgroundColor: ['#22c55e','#eab308','#f97316','#ef4444'] }]
            }
        });
    });

    refreshTimelineChart();
}

async function refreshTimelineChart() {
    const resp = await fetch('/api/analytics/timeline?interval=hour&range=24');
    const data = await resp.json();
    timelineChart.data.labels = data.map(d=>new Date(d.timestamp).toLocaleTimeString());
    timelineChart.data.datasets[0].data = data.map(d=>d.events);
    timelineChart.data.datasets[1].data = data.map(d=>d.threats);
    timelineChart.update();
}

function loadThreats() {
    const sev = document.getElementById('severity-filter').value;
    fetch(`/api/threats${sev ? `?severity=${sev}` : ''}`)
        .then(r=>r.json())
        .then(threats => {
            threatsList.innerHTML = threats.map(t => `
                <div class="threat-card ${t.severity}">
                    <div class="d-flex justify-content-between">
                        <h6><span class="badge badge-${t.severity}">${t.severity.toUpperCase()}</span> ${t.threat_type}</h6>
                        <small>${new Date(t.created_at).toLocaleString()}</small>
                    </div>
                    <p>${t.description} | Score: ${t.threat_score}</p>
                    <button class="btn btn-sm btn-outline-light" onclick="resolveThreat(${t.id})">
                        ${t.is_resolved ? 'Resolved' : 'Resolve'}
                    </button>
                </div>
            `).join('');
        });
}

function resolveThreat(id) {
    fetch(`/api/threats/${id}/resolve`, {method:'POST'}).then(() => loadThreats());
}

function lookupIP() {
    const ip = document.getElementById('ip-lookup').value;
    fetch(`/api/ip/${ip}/info`).then(r=>r.json()).then(data => {
        document.getElementById('ip-result').innerHTML = `
            <div class="stat-card">
                <h5>IP: ${data.ip} ${data.blacklisted ? '<span class="badge bg-danger">BLACKLISTED</span>' : ''}</h5>
                <p>Total Alerts: ${data.total_alerts}</p>
                <p>Severity breakdown: ${JSON.stringify(data.alert_severity_count)}</p>
                <h6>Recent Logs:</h6>
                <ul>${data.recent_logs.map(l=>`<li>${l.event_type} at ${l.timestamp}</li>`).join('')}</ul>
            </div>
        `;
    });
}

function blacklistIP() {
    const ip = document.getElementById('ip-lookup').value;
    if (!ip) {
        alert('Enter an IP address first');
        return;
    }
    fetch('/api/ip/blacklist', {
        method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({ip, reason: 'manual'})
    }).then(() => alert('Blacklisted!'));
}

function toggleDarkMode() {
    document.body.classList.toggle('dark-mode');
}

function updateThreatStats() {
    fetchStats();
    loadThreats();
}

async function simulateLog() {
    const types = ['generic','auth','network'];
    const msgs = [
        'Failed password for root from 192.168.1.100 port 22 ssh2',
        '192.168.1.101 connected to 10.0.0.5:443',
        'filterlog: 5,,,block,4,10,192.168.1.10,10.0.0.1,tcp,443'
    ];
    const random = {
        raw_message: msgs[Math.floor(Math.random()*3)],
        log_type: types[Math.floor(Math.random()*3)]
    };

    try {
        const response = await fetch('/api/ingest/log', {
            method: 'POST',
            headers: {'Content-Type':'application/json'},
            body: JSON.stringify(random)
        });
        if (!response.ok) throw new Error('Failed to send simulated log');
        showMessage('Simulated log ingested.', 'success');
        fetchLogs();
    } catch (err) {
        showMessage(err.message, 'danger');
    }
}

// Load initial threats on Threats tab click
document.querySelector('a[href="#threats"]').addEventListener('click', loadThreats);

document.addEventListener('DOMContentLoaded', () => {
    fetchStats();
    loadCharts();
    fetchLogs();
    loadThreats();
});