/**
 * Page Module: Live Host Network Monitoring
 * Handles real-time capture controls, telemetry metrics, and state transitions.
 */

const LiveMonitoringPage = {
    initialized: false,
    liveRateChart: null,
    currentState: 'STOPPED',

    init() {
        if (this.initialized) return;
        this.initialized = true;

        this.liveRateChart = SOCCharts.createLineChart('live-pps-chart', 'Incoming Packet Rate (pps)', '#4facfe', 'rgba(79, 172, 254, 0.15)');

        // Bind Controls
        const startBtn = document.getElementById('live-start-btn');
        const stopBtn = document.getElementById('live-stop-btn');
        if (startBtn) startBtn.addEventListener('click', () => this.startCapture());
        if (stopBtn) stopBtn.addEventListener('click', () => this.stopCapture());

        // Bind SSE events
        window.sse.on('telemetry', (t) => this.onTelemetry(t));
        window.sse.on('capture_started', (d) => this.updateLifecycleState(d && d.state ? d.state : 'STARTING'));
        window.sse.on('capture_live', (d) => this.updateLifecycleState(d && d.state ? d.state : 'LIVE'));
        window.sse.on('capture_stopped', (d) => this.updateLifecycleState(d && d.state ? d.state : 'STOPPED'));
        window.sse.on('capture_error', (d) => {
            this.updateLifecycleState('ERROR');
            UI.showToast(`Capture Error: ${d.error || 'Unknown error'}`, 'error');
        });
    },

    onPageActivated() {
        this.init();
        this.refreshStatus();
        this.loadInterfaces();
    },

    async loadInterfaces() {
        try {
            const res = await window.api.get('/api/monitor/interfaces');
            const ifaceSelect = document.getElementById('live-interface-select');
            if (res && res.success && res.data && ifaceSelect) {
                ifaceSelect.innerHTML = '';
                res.data.forEach(iface => {
                    const opt = document.createElement('option');
                    opt.value = iface.name;
                    opt.textContent = `${iface.name} - ${iface.description || iface.guid} (${iface.valid_ips ? iface.valid_ips.join(', ') : 'No IP'})`;
                    ifaceSelect.appendChild(opt);
                });
            }
        } catch (e) {
            console.warn('Failed to load candidate network interfaces:', e);
        }
    },

    async refreshStatus() {
        try {
            const [statusRes, hwRes] = await Promise.all([
                window.api.get('/api/status'),
                window.api.get('/api/hardware')
            ]);

            if (hwRes && hwRes.data) {
                const hw = hwRes.data;
                document.getElementById('live-adapter-name').textContent = hw.adapter_name || 'Wi-Fi';

                // 1. Windows OS Token Elevation (Independent Indicator)
                const elAdmin = document.getElementById('live-admin-status');
                if (elAdmin) {
                    elAdmin.innerHTML = hw.is_admin
                        ? '<span class="badge badge-warning">ELEVATED</span>'
                        : '<span class="badge badge-idle">NOT ELEVATED</span>';
                }

                // 2. Npcap NDIS Capture Permission (Independent Driver Policy Indicator)
                const elAccess = document.getElementById('live-npcap-access');
                if (elAccess) {
                    let accessBadge = '<span class="badge badge-idle">UNKNOWN</span>';
                    if (!hw.npcap_installed) {
                        accessBadge = '<span class="badge badge-critical" title="Npcap driver is not installed">RESTRICTED</span>';
                    } else if (hw.can_monitor_host_managed) {
                        accessBadge = '<span class="badge badge-normal" title="Host packet capture permitted by Npcap configuration">PERMITTED</span>';
                    } else if (hw.npcap_admin_only && !hw.is_admin) {
                        accessBadge = '<span class="badge badge-critical" title="Npcap AdminOnly mode enabled; elevated Administrator token required">RESTRICTED</span>';
                    } else {
                        accessBadge = '<span class="badge badge-idle">UNKNOWN</span>';
                    }
                    elAccess.innerHTML = accessBadge;
                }

                // 3. Npcap Driver Installation
                const elNpcap = document.getElementById('live-npcap-status');
                if (elNpcap) {
                    elNpcap.innerHTML = hw.npcap_installed ? `<span class="badge badge-normal">INSTALLED (v${hw.npcap_version || 'NDIS'})</span>` : '<span class="badge badge-critical">NOT INSTALLED</span>';
                }
            }

            if (statusRes && statusRes.data) {
                const state = statusRes.data.monitoring_state || statusRes.data.monitoring_status || 'STOPPED';
                this.updateLifecycleState(state);
                this.updateMetrics(statusRes.data.telemetry || {});
            }
        } catch (e) {
            console.error('Error refreshing live monitoring status:', e);
        }
    },

    updateLifecycleState(state) {
        this.currentState = state;
        const startBtn = document.getElementById('live-start-btn');
        const stopBtn = document.getElementById('live-stop-btn');
        const badge = document.getElementById('live-status-badge');

        if (!badge) return;

        switch (state) {
            case 'STARTING':
                if (startBtn) startBtn.disabled = true;
                if (stopBtn) stopBtn.disabled = true;
                badge.innerHTML = '<span class="badge badge-warning badge-pulse">STARTING (AWAITING PACKETS)</span>';
                break;
            case 'LIVE':
            case 'RUNNING':
                if (startBtn) startBtn.disabled = true;
                if (stopBtn) stopBtn.disabled = false;
                badge.innerHTML = '<span class="badge badge-normal badge-pulse">LIVE CAPTURE</span>';
                break;
            case 'STOPPING':
                if (startBtn) startBtn.disabled = true;
                if (stopBtn) stopBtn.disabled = true;
                badge.innerHTML = '<span class="badge badge-warning">STOPPING...</span>';
                break;
            case 'ERROR':
                if (startBtn) startBtn.disabled = false;
                if (stopBtn) stopBtn.disabled = true;
                badge.innerHTML = '<span class="badge badge-critical">CAPTURE ERROR</span>';
                break;
            case 'UNSUPPORTED':
                if (startBtn) startBtn.disabled = true;
                if (stopBtn) stopBtn.disabled = true;
                badge.innerHTML = '<span class="badge badge-warning">HARDWARE UNSUPPORTED</span>';
                break;
            case 'STOPPED':
            default:
                if (startBtn) startBtn.disabled = false;
                if (stopBtn) stopBtn.disabled = true;
                badge.innerHTML = '<span class="badge badge-idle">STANDBY / IDLE</span>';
                break;
        }
    },

    async startCapture() {
        const ifaceSelect = document.getElementById('live-interface-select');
        const iface = ifaceSelect ? ifaceSelect.value : null;

        this.updateLifecycleState('STARTING');

        try {
            const res = await window.api.post('/api/monitor/start', { interface: iface });
            if (res.success) {
                UI.showToast(res.message || 'Capture initialization begun. Awaiting packets...', 'info');
                this.updateLifecycleState(res.data && res.data.state ? res.data.state : 'STARTING');
            } else {
                this.updateLifecycleState('ERROR');
                UI.showToast(res.message || 'Failed to start capture.', 'error');
            }
        } catch (err) {
            this.updateLifecycleState('ERROR');
            UI.showToast(err.message, 'error');
        }
    },

    async stopCapture() {
        this.updateLifecycleState('STOPPING');
        try {
            const res = await window.api.post('/api/monitor/stop');
            if (res.success) {
                UI.showToast('Monitoring session stopped.', 'info');
                this.updateLifecycleState('STOPPED');
            }
        } catch (err) {
            UI.showToast(err.message, 'error');
            this.refreshStatus();
        }
    },

    formatUptime(sec) {
        if (!sec || sec <= 0) return '00:00:00';
        const s = Math.floor(sec % 60);
        const m = Math.floor((sec / 60) % 60);
        const h = Math.floor(sec / 3600);
        return [h, m, s].map(v => v < 10 ? '0' + v : v).join(':');
    },

    onTelemetry(t) {
        if (!t) return;
        this.updateMetrics(t);

        if (this.liveRateChart && this.liveRateChart.data) {
            const labels = this.liveRateChart.data.labels;
            const data = this.liveRateChart.data.datasets[0].data;
            labels.push(UI.formatTime(t.timestamp));
            data.push(t.packet_rate_pps || 0);
            if (labels.length > 30) {
                labels.shift();
                data.shift();
            }
            this.liveRateChart.update();
        }
    },

    updateMetrics(t) {
        // Primary metrics
        const elRecv = document.getElementById('live-total-received');
        const elProc = document.getElementById('live-total-processed');
        const elDrop = document.getElementById('live-total-dropped');
        const elQueue = document.getElementById('live-queue-pct');
        const elAnom = document.getElementById('live-active-anomalies');
        const elAlert = document.getElementById('live-confirmed-alerts');

        if (elRecv) elRecv.textContent = UI.formatNumber(t.total_packets);
        if (elProc) elProc.textContent = UI.formatNumber(t.total_processed);
        if (elDrop) elDrop.textContent = UI.formatNumber(t.total_dropped);
        if (elQueue) elQueue.textContent = UI.formatPercent(t.queue_utilization_pct);
        if (elAnom) elAnom.textContent = UI.formatNumber(t.active_anomalies_count);
        if (elAlert) elAlert.textContent = UI.formatNumber(t.confirmed_alerts_count);

        // Secondary metrics
        const elUptime = document.getElementById('live-uptime');
        const elPeak = document.getElementById('live-peak-pps');
        const elAvg = document.getElementById('live-avg-pps');
        const elFlows = document.getElementById('live-active-flows');
        const elSupp = document.getElementById('live-suppressed-alerts');
        const elTcp = document.getElementById('live-proto-tcp');
        const elUdp = document.getElementById('live-proto-udp');
        const elIcmp = document.getElementById('live-proto-icmp');
        const elLastPkt = document.getElementById('live-last-pkt-time');
        const elIngestion = document.getElementById('live-ingestion-badge');
        const elUniqFlows = document.getElementById('live-unique-flows');

        if (elIngestion) {
            const status = t.ingestion_status || 'STOPPED';
            if (status === 'ACTIVE') {
                elIngestion.innerHTML = `<span class="badge badge-normal badge-pulse">INGESTION: ACTIVE (${(t.packet_rate_pps || 0).toFixed(1)} pps)</span>`;
            } else if (status === 'IDLE') {
                elIngestion.innerHTML = `<span class="badge badge-warning">LINK: IDLE (QUIET LINK)</span>`;
            } else if (status === 'STALLED') {
                elIngestion.innerHTML = `<span class="badge badge-critical">CAPTURE: UNRESPONSIVE / STALLED</span>`;
            } else if (status === 'INITIALIZING') {
                elIngestion.innerHTML = `<span class="badge badge-warning badge-pulse">AWAITING FRAMES</span>`;
            } else {
                elIngestion.innerHTML = `<span class="badge badge-idle">STANDBY</span>`;
            }
        }

        if (elUniqFlows) {
            elUniqFlows.textContent = UI.formatNumber(t.unique_alerted_flows_count || 0);
        }

        if (elUptime) elUptime.textContent = this.formatUptime(t.capture_uptime_seconds);
        if (elPeak) elPeak.textContent = (t.peak_packet_rate_pps || 0).toFixed(1) + ' pps';
        if (elAvg) elAvg.textContent = (t.avg_packet_rate_pps || 0).toFixed(1) + ' pps';
        if (elFlows) elFlows.textContent = UI.formatNumber(t.active_flows_count);
        if (elSupp) elSupp.textContent = UI.formatNumber(t.suppressed_alerts_count);

        if (t.protocol_distribution) {
            if (elTcp) elTcp.textContent = UI.formatNumber(t.protocol_distribution.TCP || 0);
            if (elUdp) elUdp.textContent = UI.formatNumber(t.protocol_distribution.UDP || 0);
            if (elIcmp) elIcmp.textContent = UI.formatNumber(t.protocol_distribution.ICMP || 0);
        }

        if (elLastPkt) {
            elLastPkt.textContent = t.last_packet_timestamp ? UI.formatTime(t.last_packet_timestamp) : 'None';
        }
    }
};

window.nav.registerPageModule('live-monitoring', LiveMonitoringPage);
