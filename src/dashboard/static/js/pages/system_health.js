/**
 * Page Module: System Health, Hardware & Pipeline Status
 */

const SystemHealthPage = {
    initialized: false,

    init() {
        if (this.initialized) return;
        this.initialized = true;

        const refreshBtn = document.getElementById('health-refresh-btn');
        if (refreshBtn) refreshBtn.addEventListener('click', () => this.refreshHealth());
    },

    onPageActivated() {
        this.init();
        this.refreshHealth();
    },

    async refreshHealth() {
        try {
            const [healthRes, hwRes, statusRes] = await Promise.all([
                window.api.get('/api/health'),
                window.api.get('/api/hardware'),
                window.api.get('/api/status')
            ]);

            if (healthRes) {
                document.getElementById('health-backend-status').innerHTML = UI.renderStatusBadge(healthRes.status);
                document.getElementById('health-db-status').innerHTML = healthRes.database_connected
                    ? '<span class="badge badge-normal">CONNECTED (WAL Mode)</span>'
                    : '<span class="badge badge-critical">DISCONNECTED</span>';

                document.getElementById('health-cpu-usage').textContent = (healthRes.cpu_usage_pct || 0).toFixed(1) + '%';
                document.getElementById('health-mem-usage').textContent = (healthRes.memory_usage_mb || 0).toFixed(1) + ' MB';

                const models = healthRes.models_available || {};
                const stage5 = healthRes.stage_5_models || {};
                const modelList = document.getElementById('health-models-list');
                if (modelList) {
                    let itemsHtml = Object.entries(models).map(([name, avail]) => `
                        <div style="display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px solid var(--border-subtle);">
                            <span><code>${name}.joblib</code></span>
                            ${avail ? '<span class="badge badge-normal">LOADED</span>' : '<span class="badge badge-critical">MISSING</span>'}
                        </div>
                    `).join('');

                    if (stage5 && stage5.models) {
                        itemsHtml += '<div style="margin-top: 10px; font-weight: 600; color: var(--accent-cyan); font-size: 0.85rem; border-top: 1px dashed var(--border-subtle); padding-top: 8px;">STAGE 5 UNSUPERVISED (AWID2 45-FEAT BASELINE):</div>';
                        for (const [mKey, mInfo] of Object.entries(stage5.models)) {
                            itemsHtml += `
                                <div style="display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px solid var(--border-subtle);">
                                    <span><code>${mInfo.name || mKey}</code> <small style="color:var(--text-muted);">(${mInfo.n_features || 45} feats)</small></span>
                                    ${mInfo.loaded ? '<span class="badge badge-normal">LOADED</span>' : '<span class="badge badge-critical">MISSING</span>'}
                                </div>
                            `;
                        }
                    }

                    modelList.innerHTML = itemsHtml;
                }
            }

            if (hwRes && hwRes.data) {
                const hw = hwRes.data;
                document.getElementById('health-adapter-desc').textContent = hw.adapter_name;
                document.getElementById('health-os-build').textContent = hw.os;
                // Windows OS Token Privilege
                const elAdmin = document.getElementById('health-admin-priv');
                if (elAdmin) {
                    elAdmin.innerHTML = hw.is_admin
                        ? '<span class="badge badge-warning">ELEVATED</span>'
                        : '<span class="badge badge-idle">NOT ELEVATED</span>';
                }

                // Npcap Capture Access
                const elAccess = document.getElementById('health-npcap-access');
                if (elAccess) {
                    let accessBadge = '<span class="badge badge-idle">UNKNOWN</span>';
                    if (!hw.npcap_installed) {
                        accessBadge = '<span class="badge badge-critical" title="Npcap driver is not installed">RESTRICTED</span>';
                    } else if (hw.can_monitor_host_managed) {
                        accessBadge = '<span class="badge badge-normal" title="Host packet capture permitted by Npcap configuration">PERMITTED</span>';
                    } else if (hw.npcap_admin_only && !hw.is_admin) {
                        accessBadge = '<span class="badge badge-critical" title="Npcap AdminOnly mode active; elevated Administrator token required">RESTRICTED</span>';
                    } else {
                        accessBadge = '<span class="badge badge-idle">UNKNOWN</span>';
                    }
                    elAccess.innerHTML = accessBadge;
                }
                document.getElementById('health-npcap-ver').innerHTML = hw.npcap_installed
                    ? `<span class="badge badge-normal">INSTALLED (v${hw.npcap_version})</span>`
                    : '<span class="badge badge-critical">NOT INSTALLED</span>';
                document.getElementById('health-monitor-support').innerHTML = hw.can_monitor_wireless_live
                    ? '<span class="badge badge-normal">SUPPORTED</span>'
                    : '<span class="badge badge-critical">UNSUPPORTED ON BUILT-IN ADAPTER</span>';
            }

            if (statusRes && statusRes.data && statusRes.data.telemetry) {
                const t = statusRes.data.telemetry;
                document.getElementById('health-queue-fill').textContent = UI.formatPercent(t.queue_utilization_pct);
                document.getElementById('health-dropped-count').textContent = UI.formatNumber(t.total_dropped);
            }
        } catch (e) {
            console.error('Error refreshing health status:', e);
            UI.showToast(e.message, 'error');
        }
    }
};

window.nav.registerPageModule('system-health', SystemHealthPage);
