/**
 * Chart Factory & Manager for SOC Visualizations
 * Wraps window.Chart with cyber-themed styling and real-time streaming buffers.
 */

const SOCCharts = {
    // 1. Line Chart (Traffic rates, anomalies over time)
    createLineChart(canvasId, datasetLabel, strokeColor = '#00f2fe', fillColor = 'rgba(0, 242, 254, 0.12)') {
        const el = document.getElementById(canvasId);
        if (!el) return null;

        return new Chart(el, {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: datasetLabel,
                    data: [],
                    borderColor: strokeColor,
                    backgroundColor: fillColor,
                    borderWidth: 2,
                    fill: true
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });
    },

    // 2. Multi-Line Chart (Packet Rate + Anomaly Rate)
    createMultiLineChart(canvasId, datasets) {
        const el = document.getElementById(canvasId);
        if (!el) return null;

        return new Chart(el, {
            type: 'line',
            data: {
                labels: [],
                datasets: datasets
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });
    },

    // 3. Doughnut Chart (Alert Severity, Protocol Distribution)
    createDoughnutChart(canvasId, labels, data, colors) {
        const el = document.getElementById(canvasId);
        if (!el) return null;

        return new Chart(el, {
            type: 'doughnut',
            data: {
                labels: labels || [],
                datasets: [{
                    data: data || [],
                    backgroundColor: colors || ['#ef4444', '#f97316', '#eab308', '#3b82f6', '#10b981'],
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });
    },

    // 4. Bar Chart (Per-attack detection recall, packet size histograms)
    createBarChart(canvasId, labels, data, colors) {
        const el = document.getElementById(canvasId);
        if (!el) return null;

        return new Chart(el, {
            type: 'bar',
            data: {
                labels: labels || [],
                datasets: [{
                    data: data || [],
                    backgroundColor: colors || '#2979ff',
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });
    },

    // 5. Update helper
    updateChart(chart, labels, data, datasetIndex = 0) {
        if (!chart || !chart.data) return;
        if (labels) chart.data.labels = labels;
        if (chart.data.datasets && chart.data.datasets[datasetIndex]) {
            chart.data.datasets[datasetIndex].data = data;
        }
        chart.update();
    }
};

window.SOCCharts = SOCCharts;
