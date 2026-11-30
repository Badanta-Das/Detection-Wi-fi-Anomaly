/**
 * Page Module: Offline PCAP Analysis & Replay
 * Handles drag-and-drop PCAP upload, header inspection, encapsulation validation,
 * streaming replay execution, speed control, and session history management.
 */

const PCAPAnalysisPage = {
    initialized: false,
    currentDataset: null,
    activeSessionId: null,

    init() {
        if (this.initialized) return;
        this.initialized = true;

        const dropzone = document.getElementById('pcap-dropzone');
        const fileInput = document.getElementById('pcap-file-input');

        if (dropzone && fileInput) {
            dropzone.addEventListener('click', () => fileInput.click());
            dropzone.addEventListener('dragover', (e) => {
                e.preventDefault();
                dropzone.classList.add('dragover');
            });
            dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
            dropzone.addEventListener('drop', (e) => {
                e.preventDefault();
                dropzone.classList.remove('dragover');
                if (e.dataTransfer.files.length > 0) {
                    this.uploadPCAP(e.dataTransfer.files[0]);
                }
            });
            fileInput.addEventListener('change', () => {
                if (fileInput.files.length > 0) {
                    this.uploadPCAP(fileInput.files[0]);
                }
            });
        }

        // Register SSE listeners for replay events
        if (window.api && window.api.on) {
            window.api.on('pcap.replay.progress', (data) => this.onReplayProgress(data));
            window.api.on('pcap.replay.completed', (data) => this.onReplayCompleted(data));
            window.api.on('pcap.replay.stopped', (data) => this.onReplayStopped(data));
            window.api.on('pcap.replay.failed', (data) => this.onReplayFailed(data));
        }
    },

    onPageActivated() {
        this.init();
        this.loadSessions();
        this.pollReplayStatus();
    },

    async uploadPCAP(file) {
        const ext = file.name.substring(file.name.lastIndexOf('.')).toLowerCase();
        if (ext !== '.pcap' && ext !== '.pcapng') {
            UI.showToast('Please select a valid .pcap or .pcapng capture file.', 'warning');
            return;
        }

        const formData = new FormData();
        formData.append('file', file);
        formData.append('name', file.name);

        const progressEl = document.getElementById('pcap-upload-progress');
        if (progressEl) progressEl.style.display = 'block';

        try {
            const res = await window.api.postFormData('/api/pcap/upload', formData);
            if (res.success && res.data) {
                UI.showToast('PCAP uploaded and validated successfully!', 'success');
                this.currentDataset = res.data;
                this.displayPCAPDetails(res.data);
            } else {
                UI.showToast(res.error || 'PCAP upload failed.', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        } finally {
            if (progressEl) progressEl.style.display = 'none';
        }
    },

    displayPCAPDetails(ds) {
        const detailsCard = document.getElementById('pcap-details-card');
        const replayCard = document.getElementById('pcap-replay-card');
        const rejectionBanner = document.getElementById('pcap-rejection-banner');
        const rejectionText = document.getElementById('pcap-rejection-text');

        if (detailsCard) detailsCard.style.display = 'block';

        const meta = ds.metadata || ds.validation_report || {};

        document.getElementById('pcap-meta-filename').textContent = ds.original_filename;
        document.getElementById('pcap-meta-size').textContent = UI.formatBytes(ds.file_size_bytes);
        document.getElementById('pcap-meta-packets').textContent = UI.formatNumber(ds.row_or_packet_count);
        document.getElementById('pcap-meta-linktype').textContent = ds.linktype ? `DLT ${ds.linktype}` : 'Auto-detected';
        document.getElementById('pcap-meta-encap').textContent = ds.encapsulation_type || ds.schema_type;
        document.getElementById('pcap-meta-sha256').textContent = ds.sha256_hash || 'N/A';

        // Timestamps and duration
        const firstTs = meta.first_packet_time;
        const lastTs = meta.last_packet_time;
        const duration = meta.capture_duration_sec;

        document.getElementById('pcap-meta-first-ts').textContent = firstTs ? new Date(firstTs * 1000).toLocaleTimeString() : '--';
        document.getElementById('pcap-meta-last-ts').textContent = lastTs ? new Date(lastTs * 1000).toLocaleTimeString() : '--';
        document.getElementById('pcap-meta-duration').textContent = duration !== undefined ? `${duration}s` : '--';

        const isEligible = ds.replay_eligible || ds.encapsulation_type === 'IEEE_802_11' || ds.schema_type === 'PCAP_80211';

        if (isEligible) {
            document.getElementById('pcap-meta-compat').innerHTML = '<span class="badge badge-normal">COMPATIBLE 802.11</span>';
            if (rejectionBanner) rejectionBanner.style.display = 'none';
            if (replayCard) replayCard.style.display = 'block';
            this.updateReplayControls('STOPPED');
        } else {
            document.getElementById('pcap-meta-compat').innerHTML = '<span class="badge badge-critical">INCOMPATIBLE FOR 802.11 REPLAY</span>';
            if (rejectionBanner) {
                rejectionBanner.style.display = 'block';
                if (rejectionText) {
                    rejectionText.textContent = ds.rejection_reason ||
                        'Ethernet PCAP and raw 802.11 PCAP are not interchangeable. Replay is disabled for this capture because the AWID3 models require raw 802.11 wireless frames.';
                }
            }
            if (replayCard) replayCard.style.display = 'none';
        }
    },

    async startReplay() {
        if (!this.currentDataset) {
            UI.showToast('Please upload or select an 802.11 PCAP first.', 'warning');
            return;
        }

        const speedSelect = document.getElementById('pcap-speed-select');
        const speedVal = speedSelect ? speedSelect.value : 'max';

        try {
            UI.showToast('Initializing 802.11 replay engine...', 'info');
            const res = await window.api.post('/api/pcap/replay/start', {
                dataset_id: this.currentDataset.dataset_id,
                speed: speedVal
            });

            if (res.success) {
                this.activeSessionId = res.session_id;
                this.updateReplayControls('RUNNING');
                UI.showToast(`Replay started: session ${res.session_id}`, 'success');
            } else {
                UI.showToast(res.error || 'Failed to start replay.', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    async pauseReplay() {
        try {
            const res = await window.api.post('/api/pcap/replay/pause');
            if (res.success) {
                this.updateReplayControls('PAUSED');
                UI.showToast('Replay paused.', 'info');
            } else {
                UI.showToast(res.error || 'Failed to pause replay.', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    async resumeReplay() {
        try {
            const res = await window.api.post('/api/pcap/replay/resume');
            if (res.success) {
                this.updateReplayControls('RUNNING');
                UI.showToast('Replay resumed.', 'info');
            } else {
                UI.showToast(res.error || 'Failed to resume replay.', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    async stopReplay() {
        try {
            const res = await window.api.post('/api/pcap/replay/stop');
            if (res.success) {
                this.updateReplayControls('STOPPED');
                UI.showToast('Replay stopped.', 'info');
                this.loadSessions();
            } else {
                UI.showToast(res.error || 'Failed to stop replay.', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    async pollReplayStatus() {
        try {
            const res = await window.api.get('/api/pcap/replay/status');
            if (res.success && res.data) {
                const s = res.data;
                if (s.status === 'RUNNING' || s.status === 'PAUSED') {
                    const replayCard = document.getElementById('pcap-replay-card');
                    if (replayCard) replayCard.style.display = 'block';
                    this.onReplayProgress(s);
                    this.updateReplayControls(s.status);
                }
            }
        } catch (e) {
            console.debug('Replay status check:', e);
        }
    },

    onReplayProgress(p) {
        const cur = p.current_packet || 0;
        const total = p.total_packets || 0;
        const pct = p.progress_pct || 0.0;

        const strEl = document.getElementById('pcap-prog-packet-str');
        if (strEl) strEl.textContent = `${UI.formatNumber(cur)} / ${UI.formatNumber(total)} packets`;

        const pctEl = document.getElementById('pcap-prog-pct');
        if (pctEl) pctEl.textContent = `${pct.toFixed(1)}%`;

        const barEl = document.getElementById('pcap-progress-bar-fill');
        if (barEl) barEl.style.width = `${Math.min(100, Math.max(0, pct))}%`;

        const ppsEl = document.getElementById('pcap-metric-pps');
        if (ppsEl) ppsEl.textContent = `${p.throughput_pps || 0} pps`;

        const elapsedEl = document.getElementById('pcap-metric-elapsed');
        if (elapsedEl) elapsedEl.textContent = `${(p.elapsed_sec || 0).toFixed(1)}s`;

        const procEl = document.getElementById('pcap-metric-processed');
        if (procEl) procEl.textContent = UI.formatNumber(p.processed_count || 0);

        const anomEl = document.getElementById('pcap-metric-anomalies');
        if (anomEl) anomEl.textContent = UI.formatNumber(p.anomaly_count || 0);

        const alertEl = document.getElementById('pcap-metric-alerts');
        if (alertEl) alertEl.textContent = UI.formatNumber(p.alert_count || 0);
    },

    onReplayCompleted(p) {
        this.onReplayProgress(p);
        this.updateReplayControls('COMPLETED');
        UI.showToast(`Replay completed! Processed ${UI.formatNumber(p.processed_count || 0)} frames.`, 'success');
        this.loadSessions();
    },

    onReplayStopped(p) {
        this.updateReplayControls('STOPPED');
        this.loadSessions();
    },

    onReplayFailed(data) {
        this.updateReplayControls('ERROR');
        UI.showToast(`Replay failed: ${data.error}`, 'error');
        this.loadSessions();
    },

    updateReplayControls(state) {
        const badge = document.getElementById('pcap-replay-status-badge');
        const btnStart = document.getElementById('pcap-btn-start');
        const btnPause = document.getElementById('pcap-btn-pause');
        const btnResume = document.getElementById('pcap-btn-resume');
        const btnStop = document.getElementById('pcap-btn-stop');

        if (badge) {
            badge.textContent = state;
            badge.className = 'badge';
            if (state === 'RUNNING') badge.classList.add('badge-normal');
            else if (state === 'PAUSED') badge.classList.add('badge-warning');
            else if (state === 'COMPLETED') badge.classList.add('badge-info');
            else if (state === 'ERROR') badge.classList.add('badge-critical');
            else badge.classList.add('badge-idle');
        }

        if (state === 'RUNNING') {
            if (btnStart) btnStart.disabled = true;
            if (btnPause) { btnPause.style.display = 'inline-block'; btnPause.disabled = false; }
            if (btnResume) btnResume.style.display = 'none';
            if (btnStop) btnStop.disabled = false;
        } else if (state === 'PAUSED') {
            if (btnStart) btnStart.disabled = true;
            if (btnPause) btnPause.style.display = 'none';
            if (btnResume) { btnResume.style.display = 'inline-block'; btnResume.disabled = false; }
            if (btnStop) btnStop.disabled = false;
        } else {
            // STOPPED, COMPLETED, ERROR
            if (btnStart) btnStart.disabled = false;
            if (btnPause) { btnPause.style.display = 'inline-block'; btnPause.disabled = true; }
            if (btnResume) btnResume.style.display = 'none';
            if (btnStop) btnStop.disabled = true;
        }
    },

    async loadSessions() {
        const tbody = document.getElementById('pcap-sessions-tbody');
        if (!tbody) return;

        try {
            const res = await window.api.get('/api/pcap/sessions');
            const sessions = (res && res.data) || [];

            if (sessions.length === 0) {
                tbody.innerHTML = '<tr><td colspan="8" class="text-center" style="padding: 24px; color: var(--text-muted);">No replay sessions recorded yet. Start a replay above to begin.</td></tr>';
                return;
            }

            tbody.innerHTML = sessions.map(s => {
                const badgeClass = s.status === 'COMPLETED' ? 'badge-info' : (s.status === 'STOPPED' ? 'badge-idle' : 'badge-normal');
                const filename = s.source_file ? s.source_file.split(/[\/\\]/).pop() : '--';
                const startTime = s.start_time ? new Date(s.start_time * 1000).toLocaleTimeString() : '--';

                return `
                    <tr>
                        <td><code>${s.session_id}</code></td>
                        <td>${filename}</td>
                        <td><span class="badge ${badgeClass}">${s.status}</span></td>
                        <td>${UI.formatNumber(s.packet_count || 0)}</td>
                        <td>${UI.formatNumber(s.processed_count || 0)}</td>
                        <td><span style="color: ${(s.alert_count || 0) > 0 ? 'var(--severity-critical)' : 'var(--text-muted)'}; font-weight: 600;">${UI.formatNumber(s.alert_count || 0)}</span></td>
                        <td>${startTime}</td>
                        <td>
                            <div style="display: flex; gap: 6px;">
                                <button class="btn btn-secondary btn-sm" onclick="PCAPAnalysisPage.viewResults('${s.session_id}')">Results</button>
                                <button class="btn btn-danger btn-sm" onclick="PCAPAnalysisPage.deleteSession('${s.session_id}')">Delete</button>
                            </div>
                        </td>
                    </tr>
                `;
            }).join('');
        } catch (e) {
            console.error('Error loading replay sessions:', e);
            tbody.innerHTML = `<tr><td colspan="8" style="color: var(--severity-critical); text-align: center;">Failed to load sessions: ${e.message}</td></tr>`;
        }
    },

    async viewResults(sessionId) {
        try {
            const res = await window.api.get(`/api/pcap/replay/${sessionId}/results`);
            if (!res.success || !res.data) throw new Error('Results not found');

            const s = res.data.session;
            const events = res.data.events || [];

            const modalContent = `
                <div style="display: flex; flex-direction: column; gap: 12px;">
                    <div style="display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; font-size: 13px;">
                        <div><strong>Session ID:</strong> <code>${s.session_id}</code></div>
                        <div><strong>Status:</strong> <span class="badge badge-info">${s.status}</span></div>
                        <div><strong>Packets Processed:</strong> ${UI.formatNumber(s.processed_count || 0)}</div>
                        <div><strong>Confirmed Alerts:</strong> <strong style="color: var(--severity-critical);">${UI.formatNumber(s.alert_count || 0)}</strong></div>
                    </div>
                    <div style="margin-top: 10px;">
                        <strong>Recorded Investigation Events (${events.length}):</strong>
                        <div style="max-height: 250px; overflow-y: auto; margin-top: 6px; font-size: 12px;">
                            ${events.length === 0 ? '<div style="color: var(--text-muted);">No security alerts confirmed during this replay.</div>' :
                            events.map(ev => `
                                <div style="padding: 6px 10px; border-bottom: 1px solid var(--border-color); display: flex; justify-content: space-between;">
                                    <span><code>${ev.decision}</code> (${ev.forensic_reason})</span>
                                    <span class="badge badge-critical">${ev.severity}</span>
                                </div>
                            `).join('')}
                        </div>
                    </div>
                </div>
            `;
            UI.showModal(`Replay Results: ${s.session_id}`, modalContent);
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    async deleteSession(sessionId) {
        if (!confirm(`Are you sure you want to delete replay session '${sessionId}'?`)) return;
        try {
            const res = await window.api.delete(`/api/pcap/sessions/${sessionId}`);
            if (res.success) {
                UI.showToast('Replay session deleted.', 'info');
                this.loadSessions();
            } else {
                UI.showToast(res.error || 'Failed to delete session.', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    }
};

window.nav.registerPageModule('pcap-analysis', PCAPAnalysisPage);
