/**
 * Page Module: Nearby 802.11 Wi-Fi Monitoring (AWID3 Pipeline)
 */

const WiFiMonitoringPage = {
    initialized: false,

    init() {
        if (this.initialized) return;
        this.initialized = true;
    },

    onPageActivated() {
        this.init();
        this.loadPipelineStatus();
    },

    async loadPipelineStatus() {
        try {
            const [statusRes, hwRes] = await Promise.all([
                window.api.get('/api/status'),
                window.api.get('/api/hardware')
            ]);

            if (statusRes && statusRes.data) {
                const models = statusRes.data.model_status || {};
                document.getElementById('wifi-level-a-status').innerHTML = UI.renderStatusBadge(models.level_a_iforest || 'LOADED');
                document.getElementById('wifi-level-a-thresh').textContent = (models.level_a_threshold || -0.089914).toFixed(6);
                document.getElementById('wifi-level-b-status').innerHTML = UI.renderStatusBadge(models.level_b_channel || 'LOADED');
                document.getElementById('wifi-level-b-thresh').textContent = (models.level_b_threshold || -0.112306).toFixed(6);
            }

            if (hwRes && hwRes.data) {
                const hw = hwRes.data;
                const canMonitor = hw.can_monitor_wireless_live;
                const capBadge = document.getElementById('wifi-monitor-mode-cap');
                if (capBadge) {
                    capBadge.innerHTML = canMonitor
                        ? '<span class="badge badge-normal">SUPPORTED</span>'
                        : '<span class="badge badge-critical">UNSUPPORTED ON BUILT-IN ADAPTER</span>';
                }
                const explainEl = document.getElementById('wifi-hardware-explanation');
                if (explainEl) {
                    explainEl.textContent = canMonitor
                        ? 'External adapter with monitor mode detected. Live over-the-air capture is available.'
                        : `Built-in hardware (${hw.adapter_name}) under Windows NDIS driver does not support raw 802.11 monitor mode. Offline PCAP replay and AWID3 dataset laboratory are fully supported.`;
                }
            }
        } catch (e) {
            console.error('Error loading Wi-Fi pipeline status:', e);
        }
    }
};

// Page registration decoupled - Wi-Fi Monitoring hidden from operational UI
// window.nav.registerPageModule('wifi-monitoring', WiFiMonitoringPage);
