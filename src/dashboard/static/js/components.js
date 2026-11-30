/**
 * Reusable UI Components & Helpers
 * Unified Wi-Fi & Host Network Anomaly Detection System
 */

const UI = {
    // 1. TOAST NOTIFICATIONS
    showToast(message, type = 'info', duration = 4000) {
        let container = document.getElementById('toast-container');
        if (!container) {
            container = document.createElement('div');
            container.id = 'toast-container';
            container.className = 'toast-container';
            document.body.appendChild(container);
        }

        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        
        let icon = 'ℹ️';
        if (type === 'success') icon = '✅';
        if (type === 'error') icon = '⚠️';
        if (type === 'warning') icon = '⚡';

        toast.innerHTML = `<span>${icon}</span><div style="flex:1;">${message}</div>`;
        container.appendChild(toast);

        setTimeout(() => {
            toast.style.opacity = '0';
            toast.style.transform = 'translateX(100%)';
            toast.style.transition = 'all 0.3s ease';
            setTimeout(() => toast.remove(), 300);
        }, duration);
    },

    // 2. NUMBER & METRIC FORMATTERS
    formatNumber(num) {
        if (num === null || num === undefined || isNaN(num)) return '0';
        return Number(num).toLocaleString();
    },

    formatBytes(bytes) {
        if (!bytes || isNaN(bytes)) return '0 B';
        const k = 1024;
        const dm = 1;
        const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
    },

    formatTime(epochSeconds) {
        if (!epochSeconds) return '--:--:--';
        const d = new Date(epochSeconds * 1000);
        return d.toLocaleTimeString([], { hour12: false });
    },

    formatDateTime(epochSeconds) {
        if (!epochSeconds) return '--';
        const d = new Date(epochSeconds * 1000);
        return d.toISOString().replace('T', ' ').substring(0, 19);
    },

    formatPercent(val) {
        if (val === null || val === undefined || isNaN(val)) return '0.0%';
        return Number(val).toFixed(1) + '%';
    },

    // 3. BADGE GENERATORS
    renderSeverityBadge(severity) {
        const sev = (severity || 'INFO').toUpperCase();
        let cls = 'badge-info';
        if (sev === 'CRITICAL') cls = 'badge-critical';
        else if (sev === 'HIGH') cls = 'badge-high';
        else if (sev === 'MEDIUM') cls = 'badge-medium';
        else if (sev === 'LOW') cls = 'badge-low';
        return `<span class="badge ${cls}">${sev}</span>`;
    },

    renderDecisionBadge(decision) {
        const dec = (decision || 'NORMAL').toUpperCase();
        let cls = 'badge-normal';
        if (dec.includes('ATTACK')) cls = 'badge-critical';
        else if (dec.includes('VICTIM') || dec.includes('DEGRADED')) cls = 'badge-low';
        else if (dec.includes('SUSPICIOUS')) cls = 'badge-high';
        return `<span class="badge ${cls}">${dec}</span>`;
    },

    renderStatusBadge(status) {
        const s = (status || 'UNKNOWN').toUpperCase();
        let cls = 'badge-idle';
        if (s === 'RUNNING' || s === 'ACTIVE' || s === 'HEALTHY') cls = 'badge-active badge-pulse';
        else if (s === 'ERROR' || s === 'FAILED' || s === 'DEGRADED') cls = 'badge-critical';
        else if (s === 'COMPLETED') cls = 'badge-normal';
        return `<span class="badge ${cls}">${s}</span>`;
    },

    // 4. EMPTY STATES
    renderEmptyState(title, message, icon = '📂') {
        return `
            <div class="empty-state">
                <div class="empty-state-icon">${icon}</div>
                <div class="empty-state-title">${title}</div>
                <div class="empty-state-text">${message}</div>
            </div>
        `;
    },

    // 5. MODALS
    showModal(title, htmlContent, onConfirm = null, confirmText = 'Confirm') {
        let backdrop = document.getElementById('global-modal');
        if (!backdrop) {
            backdrop = document.createElement('div');
            backdrop.id = 'global-modal';
            backdrop.className = 'modal-backdrop';
            backdrop.innerHTML = `
                <div class="modal-dialog">
                    <div class="modal-header">
                        <div class="modal-title" id="global-modal-title"></div>
                        <button class="modal-close" onclick="UI.closeModal()">&times;</button>
                    </div>
                    <div class="modal-body" id="global-modal-body"></div>
                    <div class="modal-footer" id="global-modal-footer"></div>
                </div>
            `;
            document.body.appendChild(backdrop);
        }

        document.getElementById('global-modal-title').textContent = title;
        document.getElementById('global-modal-body').innerHTML = htmlContent;

        const footer = document.getElementById('global-modal-footer');
        footer.innerHTML = `
            <button class="btn btn-secondary" onclick="UI.closeModal()">Close</button>
            ${onConfirm ? `<button class="btn btn-primary" id="global-modal-confirm-btn">${confirmText}</button>` : ''}
        `;

        if (onConfirm) {
            document.getElementById('global-modal-confirm-btn').onclick = () => {
                onConfirm();
                UI.closeModal();
            };
        }

        backdrop.classList.add('active');
    },

    closeModal() {
        const backdrop = document.getElementById('global-modal');
        if (backdrop) backdrop.classList.remove('active');
    },

    hideModal() {
        this.closeModal();
    }
};

window.UI = UI;
