/**
 * Main Application Orchestrator
 * Bootstraps API Client, SSE Stream, Navigation Router, and Topbar Real-Time Widgets.
 */

document.addEventListener('DOMContentLoaded', () => {
    console.log('[SOC Dashboard] Bootstrapping cybersecurity monitoring application...');

    // 1. Start Clock Ticker
    const clockEl = document.getElementById('topbar-clock');
    if (clockEl) {
        const updateClock = () => {
            const now = new Date();
            clockEl.textContent = now.toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
        };
        updateClock();
        setInterval(updateClock, 1000);
    }

    // 2. Initialize SSE Stream & Status Indicator
    const sseIndicator = document.getElementById('topbar-stream-indicator');
    window.sse.on('connection_status', (status) => {
        if (!sseIndicator) return;
        if (status.connected) {
            sseIndicator.innerHTML = '<span class="status-indicator"></span> LIVE STREAM';
            sseIndicator.className = 'status-pill';
        } else {
            sseIndicator.innerHTML = `<span class="status-indicator"></span> ${status.status}`;
            sseIndicator.className = 'status-pill stopped';
        }
    });

    window.sse.connect();

    // 3. Initialize Navigation Router
    window.nav.init();

    console.log('[SOC Dashboard] Application operational and stream active.');
});
