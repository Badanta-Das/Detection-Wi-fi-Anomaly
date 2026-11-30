/**
 * Page Module: Historical Sessions & Forensic Reports
 */

const ReportsPage = {
    initialized: false,

    init() {
        if (this.initialized) return;
        this.initialized = true;
    },

    onPageActivated() {
        this.init();
        this.loadSessions();
    },

    async loadSessions() {
        const tbody = document.getElementById('reports-sessions-tbody');
        if (!tbody) return;

        try {
            const res = await window.api.get('/api/reports/sessions', { limit: 50 });
            const sessions = (res && res.data) || [];

            if (sessions.length === 0) {
                tbody.innerHTML = `<tr><td colspan="7" class="text-center" style="padding: 30px; color: var(--text-muted);">No historical monitoring sessions recorded yet.</td></tr>`;
                return;
            }

            tbody.innerHTML = sessions.map(s => {
                const duration = s.stop_time ? Math.round(s.stop_time - s.start_time) + 's' : 'Active / Interrupted';
                return `
                    <tr>
                        <td><code>${s.session_id}</code></td>
                        <td>${UI.formatDateTime(s.start_time)}</td>
                        <td><span class="badge badge-info">${s.mode}</span></td>
                        <td>${UI.renderStatusBadge(s.status)}</td>
                        <td>${UI.formatNumber(s.packet_count)}</td>
                        <td>${UI.formatNumber(s.alert_count)}</td>
                        <td>
                            <a href="/api/reports/session/${s.session_id}/export/csv" class="btn btn-primary btn-sm" download>Export CSV</a>
                        </td>
                    </tr>
                `;
            }).join('');
        } catch (e) {
            console.error('Error loading reports sessions:', e);
            tbody.innerHTML = `<tr><td colspan="7" style="color: var(--severity-critical); text-align: center;">Error: ${e.message}</td></tr>`;
        }
    }
};

window.nav.registerPageModule('reports', ReportsPage);
