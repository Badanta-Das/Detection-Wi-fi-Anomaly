/**
 * Page Module: Overview Dashboard
 */

const OverviewPage = {
    trafficChart: null,
    severityChart: null,
    protocolChart: null,
    initialized: false,

    init() {
        if (this.initialized) return;
        this.initialized = true;

        // Initialize Charts
        this.trafficChart = SOCCharts.createLineChart('overview-traffic-chart', 'Packet Rate (pps)', '#00f2fe', 'rgba(0, 242, 254, 0.12)');
        this.severityChart = SOCCharts.createDoughnutChart('overview-severity-chart', ['Critical', 'High', 'Medium', 'Low', 'Info'], [0, 0, 0, 0, 0]);
        this.protocolChart = SOCCharts.createDoughnutChart('overview-protocol-chart', ['TCP', 'UDP', 'ICMP', 'Dot11', 'Other'], [0, 0, 0, 0, 0], ['#00f2fe', '#2979ff', '#f97316', '#10b981', '#64748b']);

        // Register SSE listeners
        window.sse.on('telemetry', (data) => this.handleTelemetryTick(data));
        window.sse.on('security_alert', (event) => this.handleNewAlert(event));
        window.sse.on('capture_started', () => this.refreshData());
        window.sse.on('capture_stopped', () => this.refreshData());

        this.refreshData();
    },

    onPageActivated() {
        this.init();
        this.refreshData();
    },

    async refreshData() {
        try {
            const [statusRes, historyRes, eventsRes] = await Promise.all([
                window.api.get('/api/status'),
                window.api.get('/api/telemetry/history'),
                window.api.get('/api/events/search', { limit: 10 })
            ]);

            if (statusRes && statusRes.data) {
                this.updateStatusCards(statusRes.data);
            }

            if (historyRes && historyRes.data && historyRes.data.length > 0) {
                this.updateTrafficHistory(historyRes.data);
            }

            if (eventsRes && eventsRes.data) {
                this.updateRecentEventsTable(eventsRes.data);
                this.updateSeverityDistribution(eventsRes.data);
            }
        } catch (err) {
            console.error('Error refreshing overview data:', err);
        }
    },

    updateStatusCards(data) {
        const t = data.telemetry || {};
        const hw = data.hardware || {};

        document.getElementById('overview-total-packets').textContent = UI.formatNumber(t.total_packets);
        document.getElementById('overview-packet-rate').textContent = (t.packet_rate_pps || 0).toFixed(1) + ' pps';
        document.getElementById('overview-anomalies').textContent = UI.formatNumber(t.active_anomalies_count);
        document.getElementById('overview-confirmed-alerts').textContent = UI.formatNumber(t.confirmed_alerts_count);
        document.getElementById('overview-suppressed-alerts').textContent = UI.formatNumber(t.suppressed_alerts_count);
        document.getElementById('overview-dropped-packets').textContent = UI.formatNumber(t.total_dropped);
        document.getElementById('overview-queue-fill').textContent = UI.formatPercent(t.queue_utilization_pct);

        // Topbar status updates
        const topStatus = document.getElementById('topbar-monitor-status');
        const topSource = document.getElementById('topbar-capture-source');
        if (topStatus) {
            const state = (data.monitoring_state || data.monitoring_status || 'STOPPED').toUpperCase();
            topStatus.textContent = state;
            let pillClass = 'stopped';
            if (state === 'LIVE' || state === 'RUNNING') pillClass = 'live';
            else if (state === 'STARTING') pillClass = 'starting';
            else if (state === 'STOPPING') pillClass = 'stopping';
            else if (state === 'ERROR') pillClass = 'error';
            else if (state === 'UNSUPPORTED') pillClass = 'unsupported';
            topStatus.className = `status-pill ${pillClass}`;
        }
        if (topSource) {
            topSource.textContent = data.active_capture_source || 'IDLE';
        }
    },

    handleTelemetryTick(t) {
        if (!t) return;
        document.getElementById('overview-total-packets').textContent = UI.formatNumber(t.total_packets);
        document.getElementById('overview-packet-rate').textContent = (t.packet_rate_pps || 0).toFixed(1) + ' pps';
        document.getElementById('overview-anomalies').textContent = UI.formatNumber(t.active_anomalies_count);
        document.getElementById('overview-confirmed-alerts').textContent = UI.formatNumber(t.confirmed_alerts_count);
        document.getElementById('overview-suppressed-alerts').textContent = UI.formatNumber(t.suppressed_alerts_count);
        document.getElementById('overview-dropped-packets').textContent = UI.formatNumber(t.total_dropped);
        document.getElementById('overview-queue-fill').textContent = UI.formatPercent(t.queue_utilization_pct);

        // Append to line chart
        if (this.trafficChart && this.trafficChart.data) {
            const timeLabel = UI.formatTime(t.timestamp);
            const labels = this.trafficChart.data.labels;
            const data = this.trafficChart.data.datasets[0].data;

            labels.push(timeLabel);
            data.push(t.packet_rate_pps || 0);

            if (labels.length > 30) {
                labels.shift();
                data.shift();
            }
            this.trafficChart.update();
        }
    },

    updateTrafficHistory(history) {
        if (!this.trafficChart) return;
        const labels = history.map(h => UI.formatTime(h.timestamp));
        const data = history.map(h => h.packet_rate_pps || 0);
        SOCCharts.updateChart(this.trafficChart, labels, data);
    },

    updateSeverityDistribution(events) {
        if (!this.severityChart) return;
        const counts = { 'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0 };
        events.forEach(e => {
            const s = (e.severity || 'INFO').toUpperCase();
            if (counts[s] !== undefined) counts[s]++;
        });
        const data = [counts['CRITICAL'], counts['HIGH'], counts['MEDIUM'], counts['LOW'], counts['INFO']];
        SOCCharts.updateChart(this.severityChart, ['Critical', 'High', 'Medium', 'Low', 'Info'], data);
    },

    formatProvenanceBadge(ev) {
        if (!ev) return '<span class="badge badge-idle">UNKNOWN</span>';
        const rawSource = ev.capture_source || '';
        const eventId = ev.event_id || '';
        const isSynth = rawSource === 'SYNTHETIC_DEMO' || eventId.startsWith('EVT-SYNTH-');
        const isAwid3 = eventId.startsWith('EVT-AWID3-');
        const isReplay = rawSource === 'PCAP_REPLAY' || eventId.startsWith('evt_replay_');
        const isHostIp = rawSource === 'HOST_IP';

        if (isSynth) {
            return `<span class="badge badge-warning" title="Synthetic simulation demo record (not real wireless capture)">SYNTHETIC (Simulated)</span>`;
        }
        if (isReplay) {
            return `<span class="badge badge-info" title="Controlled offline PCAP replay stream">PCAP_REPLAY</span>`;
        }
        if (isHostIp) {
            return `<span class="badge badge-normal" title="Live host managed IP capture (Ax211)">HOST_IP</span>`;
        }
        if (isAwid3 || rawSource === 'WIFI_80211') {
            const label = isAwid3 ? 'WIFI_80211 (AWID3)' : 'WIFI_80211';
            return `<span class="badge badge-info" title="Reference 802.11 dataset frame / physical interface">${label}</span>`;
        }
        return `<span class="badge badge-idle">${rawSource || 'UNKNOWN'}</span>`;
    },

    updateRecentEventsTable(events) {
        const tbody = document.getElementById('overview-recent-events-tbody');
        if (!tbody) return;

        if (!events || events.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" class="text-center" style="padding: 30px; color: var(--text-muted);">No security events detected. System operating normally.</td></tr>`;
            return;
        }

        tbody.innerHTML = events.map(ev => `
            <tr>
                <td><code>${ev.event_id.substring(0, 8)}</code></td>
                <td>${UI.formatTime(ev.timestamp)}</td>
                <td>${this.formatProvenanceBadge(ev)}</td>
                <td>${UI.renderSeverityBadge(ev.severity)}</td>
                <td>${UI.renderDecisionBadge(ev.decision)}</td>
                <td><code>${ev.anomaly_score.toFixed(4)}</code></td>
                <td style="max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${ev.forensic_reason}">${ev.forensic_reason}</td>
            </tr>
        `).join('');
    },

    handleNewAlert(ev) {
        UI.showToast(`Alert Detected: ${ev.forensic_reason}`, ev.severity === 'CRITICAL' ? 'error' : 'warning');
        this.refreshData();
    }
};

window.nav.registerPageModule('overview', OverviewPage);
