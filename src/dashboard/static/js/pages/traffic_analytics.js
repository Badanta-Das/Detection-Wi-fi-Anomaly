/**
 * Page Module: Network Traffic & Flow Analytics
 */

const TrafficAnalyticsPage = {
    initialized: false,
    rateChart: null,
    protoChart: null,

    init() {
        if (this.initialized) return;
        this.initialized = true;

        this.rateChart = SOCCharts.createLineChart('analytics-rate-chart', 'Traffic Rate (pps)', '#00f2fe', 'rgba(0, 242, 254, 0.1)');
        this.protoChart = SOCCharts.createDoughnutChart('analytics-proto-chart', ['TCP', 'UDP', 'ICMP', 'Dot11', 'Other'], [70, 20, 5, 3, 2], ['#00f2fe', '#2979ff', '#f97316', '#10b981', '#64748b']);
    },

    onPageActivated() {
        this.init();
        this.refreshAnalytics();
    },

    async refreshAnalytics() {
        try {
            const [statusRes, historyRes] = await Promise.all([
                window.api.get('/api/status'),
                window.api.get('/api/telemetry/history')
            ]);

            if (statusRes && statusRes.data) {
                const t = statusRes.data.telemetry || {};
                document.getElementById('analytics-total-pkts').textContent = UI.formatNumber(t.total_packets);
                document.getElementById('analytics-proc-pkts').textContent = UI.formatNumber(t.total_processed);
                document.getElementById('analytics-drop-pkts').textContent = UI.formatNumber(t.total_dropped);
                document.getElementById('analytics-line-rate').textContent = (t.packet_rate_pps || 0).toFixed(1) + ' pps';
            }

            if (historyRes && historyRes.data && this.rateChart) {
                const labels = historyRes.data.map(h => UI.formatTime(h.timestamp));
                const data = historyRes.data.map(h => h.packet_rate_pps || 0);
                SOCCharts.updateChart(this.rateChart, labels, data);
            }
        } catch (e) {
            console.error('Error refreshing traffic analytics:', e);
        }
    }
};

window.nav.registerPageModule('traffic-analytics', TrafficAnalyticsPage);
