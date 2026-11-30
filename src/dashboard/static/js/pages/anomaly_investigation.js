/**
 * Page Module: Security Anomaly Investigation & Forensic Reporting Centre (Phase 5.6)
 * Multi-criteria search, event correlation, evidence management, chain of custody,
 * attack hypotheses with conservative attribution, versioned analyst notes,
 * and immutable JSON/CSV report generation.
 */

const AnomalyInvestigationPage = {
    initialized: false,
    activeInvestigationId: null,
    activeTab: 'overview',
    currentPage: 0,
    pageSize: 25,
    totalRecords: 0,
    selectedEventIds: new Set(),

    init() {
        if (this.initialized) return;
        this.initialized = true;

        // 1. Tab Navigation
        document.querySelectorAll('.inv-tab-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const tab = e.currentTarget.getAttribute('data-tab');
                this.switchTab(tab);
            });
        });

        // 2. Active Investigation Selector
        const selector = document.getElementById('inv-active-selector');
        if (selector) {
            selector.addEventListener('change', (e) => {
                this.setActiveInvestigation(e.target.value);
            });
        }

        // 3. New Investigation Button
        const btnNew = document.getElementById('inv-btn-new');
        if (btnNew) btnNew.addEventListener('click', () => this.showCreateInvestigationModal());

        // 4. Correlate Button
        const btnCorr = document.getElementById('inv-btn-correlate');
        if (btnCorr) btnCorr.addEventListener('click', () => this.showCorrelationModal());

        // 5. Generate Report Button
        const btnRep = document.getElementById('inv-btn-generate-report') || document.getElementById('inv-btn-export-menu');
        if (btnRep) btnRep.addEventListener('click', () => this.showGenerateReportModal());

        // 6. Evidence Ingest Button
        const btnUpEv = document.getElementById('inv-btn-upload-evidence');
        if (btnUpEv) btnUpEv.addEventListener('click', () => this.showUploadEvidenceModal());

        // 7. Hypothesis Button
        const btnHyp = document.getElementById('inv-btn-new-hypothesis');
        if (btnHyp) btnHyp.addEventListener('click', () => this.showProposeHypothesisModal());

        // 8. Note Button
        const btnNote = document.getElementById('inv-btn-add-note');
        if (btnNote) btnNote.addEventListener('click', () => this.showAddNoteModal());

        // 9. Timeline Milestone Button
        const btnTl = document.getElementById('inv-btn-add-timeline');
        if (btnTl) btnTl.addEventListener('click', () => this.showAddTimelineModal());

        // 10. Summary Edit Button
        const btnSummary = document.getElementById('inv-btn-edit-summary');
        if (btnSummary) btnSummary.addEventListener('click', () => this.showEditSummaryModal());

        // 11. Preserved Events Form & Pagination
        const filterForm = document.getElementById('investigation-filter-form');
        if (filterForm) {
            filterForm.addEventListener('submit', (e) => {
                e.preventDefault();
                this.currentPage = 0;
                this.fetchEvents();
            });
        }

        const prevBtn = document.getElementById('inv-prev-btn');
        const nextBtn = document.getElementById('inv-next-btn');
        if (prevBtn) prevBtn.addEventListener('click', () => this.changePage(-1));
        if (nextBtn) nextBtn.addEventListener('click', () => this.changePage(1));

        // Event Selection for Linking
        const selectAll = document.getElementById('inv-select-all-events');
        if (selectAll) {
            selectAll.addEventListener('change', (e) => {
                const checked = e.target.checked;
                document.querySelectorAll('.inv-event-checkbox').forEach(cb => {
                    cb.checked = checked;
                    const eid = cb.getAttribute('data-id');
                    if (checked) this.selectedEventIds.add(eid);
                    else this.selectedEventIds.delete(eid);
                });
                this.updateLinkSelectedBtn();
            });
        }

        const btnLinkSel = document.getElementById('inv-btn-link-selected');
        if (btnLinkSel) {
            btnLinkSel.addEventListener('click', () => this.linkSelectedEventsToActiveInv());
        }
    },

    async onPageActivated() {
        this.init();
        await this.loadInvestigationList();
        this.fetchEvents();
    },

    // ==========================================
    // TAB SWITCHING
    // ==========================================

    switchTab(tabName) {
        this.activeTab = tabName;
        document.querySelectorAll('.inv-tab-btn').forEach(btn => {
            btn.classList.toggle('active', btn.getAttribute('data-tab') === tabName);
        });
        document.querySelectorAll('.inv-tab-pane').forEach(pane => {
            pane.style.display = (pane.id === `inv-tab-pane-${tabName}`) ? 'block' : 'none';
        });

        if (this.activeInvestigationId) {
            if (tabName === 'timeline') this.loadTimeline();
            else if (tabName === 'evidence') this.loadEvidence();
            else if (tabName === 'hypotheses') this.loadHypotheses();
            else if (tabName === 'notes') this.loadNotes();
            else if (tabName === 'reports') this.loadReports();
            else if (tabName === 'audit') this.loadAuditHistory();
            else if (tabName === 'overview') this.loadInvestigationDetails(this.activeInvestigationId);
        }
    },

    // ==========================================
    // INVESTIGATION SELECTOR & BANNER
    // ==========================================

    async loadInvestigationList(selectId = null) {
        const selector = document.getElementById('inv-active-selector');
        if (!selector) return;

        try {
            const res = await window.api.get('/api/investigations', { limit: 100 });
            const list = (res && res.data) || [];

            if (list.length === 0) {
                selector.innerHTML = '<option value="">No investigations (Click "New Investigation")</option>';
                this.activeInvestigationId = null;
                this.renderEmptyBanner();
                return;
            }

            selector.innerHTML = list.map(inv => `
                <option value="${inv.investigation_id}">${inv.investigation_id} - ${inv.title} (${inv.status})</option>
            `).join('');

            const targetId = selectId || this.activeInvestigationId || list[0].investigation_id;
            selector.value = targetId;
            await this.setActiveInvestigation(targetId);
        } catch (e) {
            console.error('Error loading investigations:', e);
        }
    },

    async setActiveInvestigation(invId) {
        if (!invId) return;
        this.activeInvestigationId = invId;
        await this.loadInvestigationDetails(invId);
        if (this.activeTab !== 'events' && this.activeTab !== 'overview') {
            this.switchTab(this.activeTab);
        }
    },

    async loadInvestigationDetails(invId) {
        try {
            const res = await window.api.get(`/api/investigations/${invId}`);
            if (!res.success || !res.data) return;
            const inv = res.data;

            // Update Banner
            document.getElementById('inv-banner-id').textContent = inv.investigation_id;
            document.getElementById('inv-banner-title').textContent = inv.title;
            document.getElementById('inv-banner-analyst').textContent = inv.lead_analyst || 'SOC Analyst';
            document.getElementById('inv-banner-team').textContent = inv.assigned_team || 'SOC Tier 2';
            document.getElementById('inv-banner-created').textContent = UI.formatDateTime(inv.created_at);
            document.getElementById('inv-banner-updated').textContent = UI.formatDateTime(inv.updated_at);

            // Badges
            this.updateBadge('inv-banner-status-badge', inv.status, this.getStatusBadgeClass(inv.status));
            this.updateBadge('inv-banner-severity-badge', inv.severity, `badge-${inv.severity.toLowerCase()}`);
            this.updateBadge('inv-banner-priority-badge', `PRIORITY: ${inv.priority}`, 'badge-info');

            // Quick Status Controls
            this.renderLifecycleControls(inv);

            // Tab Counters & Overview KPIs
            const evCount = inv.event_count || 0;
            const evdCount = inv.evidence_count || 0;
            const hypCount = inv.hypothesis_count || 0;

            document.getElementById('inv-tab-event-count').textContent = evCount;
            document.getElementById('inv-tab-evidence-count').textContent = evdCount;
            document.getElementById('inv-tab-hyp-count').textContent = hypCount;

            document.getElementById('inv-overview-event-count').textContent = evCount;
            document.getElementById('inv-overview-evidence-count').textContent = evdCount;
            document.getElementById('inv-overview-hyp-count').textContent = hypCount;

            // Overview Summary & Verdict
            document.getElementById('inv-overview-summary-text').textContent = inv.summary || 'No summary entered yet. Click "Edit" to summarize findings.';
            document.getElementById('inv-overview-verdict-text').textContent = inv.conclusion_verdict || 'INSUFFICIENT EVIDENCE FOR ATTRIBUTION';

            // Overview Metadata
            document.getElementById('inv-meta-team').textContent = inv.assigned_team || 'SOC Tier 2';
            document.getElementById('inv-meta-lead').textContent = inv.lead_analyst || 'SOC Analyst';
            document.getElementById('inv-meta-tags').textContent = (inv.tags && inv.tags.length) ? inv.tags.join(', ') : 'None';
            document.getElementById('inv-meta-created').textContent = UI.formatDateTime(inv.created_at);
            document.getElementById('inv-meta-updated').textContent = UI.formatDateTime(inv.updated_at);
            document.getElementById('inv-meta-closed').textContent = inv.closed_at ? UI.formatDateTime(inv.closed_at) : 'N/A (Active)';

            // Refresh note count
            const notesRes = await window.api.get(`/api/investigations/${invId}/notes`);
            const notesCount = (notesRes && notesRes.data) ? notesRes.data.length : 0;
            document.getElementById('inv-tab-note-count').textContent = notesCount;
            document.getElementById('inv-overview-note-count').textContent = notesCount;

            // Refresh report count
            const repRes = await window.api.get(`/api/investigations/${invId}/reports`);
            const repCount = (repRes && repRes.data) ? repRes.data.length : 0;
            document.getElementById('inv-tab-report-count').textContent = repCount;

        } catch (e) {
            console.error('Error loading investigation details:', e);
        }
    },

    renderEmptyBanner() {
        document.getElementById('inv-banner-id').textContent = 'NO-ACTIVE-INV';
        document.getElementById('inv-banner-title').textContent = 'No investigation active';
        document.getElementById('inv-lifecycle-controls').innerHTML = '';
    },

    updateBadge(elementId, text, className) {
        const el = document.getElementById(elementId);
        if (el) {
            el.textContent = text;
            el.className = `badge ${className}`;
        }
    },

    getStatusBadgeClass(status) {
        switch (status) {
            case 'OPEN': return 'badge-info';
            case 'IN_PROGRESS': return 'badge-medium';
            case 'UNDER_REVIEW': return 'badge-high';
            case 'CONCLUDED': return 'badge-low';
            case 'CLOSED': return 'badge-low';
            case 'REOPENED': return 'badge-critical';
            default: return 'badge-info';
        }
    },

    renderLifecycleControls(inv) {
        const container = document.getElementById('inv-lifecycle-controls');
        if (!container) return;

        const current = inv.status;
        const buttons = [];

        if (current === 'OPEN') {
            buttons.push(`<button class="btn btn-sm btn-primary" onclick="AnomalyInvestigationPage.transitionStatus('IN_PROGRESS')">▶️ Start Triage</button>`);
            buttons.push(`<button class="btn btn-sm btn-secondary" onclick="AnomalyInvestigationPage.transitionStatus('CLOSED')">✖ Close</button>`);
        } else if (current === 'IN_PROGRESS') {
            buttons.push(`<button class="btn btn-sm btn-secondary" onclick="AnomalyInvestigationPage.transitionStatus('UNDER_REVIEW')">🔍 Submit Review</button>`);
            buttons.push(`<button class="btn btn-sm btn-primary" onclick="AnomalyInvestigationPage.transitionStatus('CONCLUDED')">✓ Conclude</button>`);
            buttons.push(`<button class="btn btn-sm btn-secondary" onclick="AnomalyInvestigationPage.transitionStatus('CLOSED')">✖ Close</button>`);
        } else if (current === 'UNDER_REVIEW') {
            buttons.push(`<button class="btn btn-sm btn-secondary" onclick="AnomalyInvestigationPage.transitionStatus('IN_PROGRESS')">↩ Revert to Triage</button>`);
            buttons.push(`<button class="btn btn-sm btn-primary" onclick="AnomalyInvestigationPage.transitionStatus('CONCLUDED')">✓ Approve & Conclude</button>`);
        } else if (current === 'CONCLUDED') {
            buttons.push(`<button class="btn btn-sm btn-secondary" onclick="AnomalyInvestigationPage.transitionStatus('CLOSED')">🔒 Archive & Close</button>`);
            buttons.push(`<button class="btn btn-sm btn-secondary" onclick="AnomalyInvestigationPage.transitionStatus('REOPENED')">🔓 Reopen</button>`);
        } else if (current === 'CLOSED') {
            buttons.push(`<button class="btn btn-sm btn-primary" onclick="AnomalyInvestigationPage.transitionStatus('REOPENED')">🔓 Reopen Investigation</button>`);
        } else if (current === 'REOPENED') {
            buttons.push(`<button class="btn btn-sm btn-primary" onclick="AnomalyInvestigationPage.transitionStatus('IN_PROGRESS')">▶️ Resume Triage</button>`);
            buttons.push(`<button class="btn btn-sm btn-secondary" onclick="AnomalyInvestigationPage.transitionStatus('CLOSED')">✖ Re-Close</button>`);
        }

        container.innerHTML = buttons.join('');
    },

    async transitionStatus(newStatus) {
        if (!this.activeInvestigationId) return;
        const reason = prompt(`Enter reason for transition to ${newStatus}:`, `Transitioned by analyst`);
        if (reason === null) return;

        try {
            const res = await window.api.post(`/api/investigations/${this.activeInvestigationId}/status`, {
                status: newStatus,
                reason: reason || 'Status transitioned via SOC UI',
                actor: 'SOC Analyst'
            });
            if (res.success) {
                UI.showToast(`Status updated to ${newStatus}`, 'success');
                await this.loadInvestigationList(this.activeInvestigationId);
            } else {
                UI.showToast(res.error || 'Transition failed', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    // ==========================================
    // TAB 2: TIMELINE
    // ==========================================

    async loadTimeline() {
        const container = document.getElementById('inv-timeline-list');
        if (!container || !this.activeInvestigationId) return;

        try {
            const res = await window.api.get(`/api/investigations/${this.activeInvestigationId}/timeline`);
            const items = (res && res.data) || [];

            if (items.length === 0) {
                container.innerHTML = `<div style="text-align: center; color: var(--text-muted); padding: 30px;">No timeline events recorded yet.</div>`;
                return;
            }

            container.innerHTML = items.map(t => {
                let icon = '📌';
                if (t.entry_type === 'STATUS_CHANGE') icon = '🔄';
                else if (t.entry_type === 'EVENT_LINKED') icon = '📋';
                else if (t.entry_type === 'EVIDENCE_ADDED') icon = '🔒';
                else if (t.entry_type === 'HYPOTHESIS_FORMED') icon = '💡';
                else if (t.entry_type === 'ATTRIBUTION_UPDATE') icon = '⚖️';
                else if (t.entry_type === 'REPORT_GENERATED') icon = '📄';

                return `
                    <div style="display: flex; gap: 14px; align-items: flex-start; padding: 12px 16px; background: rgba(15, 23, 42, 0.4); border-left: 3px solid var(--primary-color); border-radius: 4px;">
                        <div style="font-size: 20px;">${icon}</div>
                        <div style="flex: 1;">
                            <div style="display: flex; justify-content: space-between; align-items: center;">
                                <strong style="color: var(--text-bright); font-size: 13px;">${t.title}</strong>
                                <span style="font-size: 11px; color: var(--text-muted);">${UI.formatDateTime(t.timestamp)}</span>
                            </div>
                            <div style="color: var(--text-base); font-size: 12px; margin-top: 4px;">${t.description || ''}</div>
                            <div style="font-size: 11px; color: var(--text-muted); margin-top: 4px;">Actor: <strong>${t.actor}</strong> &bull; Type: <code>${t.entry_type}</code></div>
                        </div>
                    </div>
                `;
            }).join('');
        } catch (e) {
            container.innerHTML = `<div style="color: var(--severity-critical); text-align: center;">Error: ${e.message}</div>`;
        }
    },

    // ==========================================
    // TAB 3: EVENTS (Preserved IDs & Logic)
    // ==========================================

    async fetchEvents() {
        const source = document.getElementById('inv-source-filter')?.value || '';
        const severity = document.getElementById('inv-severity-filter')?.value || '';
        const decision = document.getElementById('inv-decision-filter')?.value || '';
        const minScore = document.getElementById('inv-score-filter')?.value || '';

        const params = {
            limit: this.pageSize,
            offset: this.currentPage * this.pageSize
        };
        if (source) params.source = source;
        if (severity) params.severity = severity;
        if (decision) params.decision = decision;
        if (minScore) params.min_score = minScore;

        const tbody = document.getElementById('investigation-events-tbody');
        if (!tbody) return;

        try {
            const res = await window.api.get('/api/events/search', params);
            const events = (res && res.data) || [];
            this.totalRecords = (res && res.total) || 0;

            this.updatePaginationControls();

            if (events.length === 0) {
                tbody.innerHTML = `<tr><td colspan="9" class="text-center" style="padding: 30px; color: var(--text-muted);">No security events matching filter criteria.</td></tr>`;
                return;
            }

            tbody.innerHTML = events.map(ev => {
                const isChecked = this.selectedEventIds.has(ev.event_id) ? 'checked' : '';
                return `
                    <tr>
                        <td>
                            <input type="checkbox" class="inv-event-checkbox" data-id="${ev.event_id}" ${isChecked} onchange="AnomalyInvestigationPage.toggleEventSelection('${ev.event_id}', this.checked)">
                        </td>
                        <td><code>${ev.event_id.substring(0, 10)}</code></td>
                        <td>${UI.formatDateTime(ev.timestamp)}</td>
                        <td><span class="badge badge-info">${ev.capture_source}</span></td>
                        <td>${UI.renderSeverityBadge(ev.severity)}</td>
                        <td>${UI.renderDecisionBadge(ev.decision)}</td>
                        <td><code>${Number(ev.anomaly_score).toFixed(4)}</code></td>
                        <td>${ev.is_suppressed ? '<span class="badge badge-low">SUPPRESSED (VICTIM)</span>' : '<span class="badge badge-critical">CONFIRMED</span>'}</td>
                        <td>
                            <button class="btn btn-secondary btn-sm" onclick="AnomalyInvestigationPage.drillDown('${ev.event_id}')">Forensics</button>
                        </td>
                    </tr>
                `;
            }).join('');
        } catch (e) {
            console.error('Error fetching investigation events:', e);
            tbody.innerHTML = `<tr><td colspan="9" style="color: var(--severity-critical); text-align: center;">Error: ${e.message}</td></tr>`;
        }
    },

    toggleEventSelection(eventId, isChecked) {
        if (isChecked) this.selectedEventIds.add(eventId);
        else this.selectedEventIds.delete(eventId);
        this.updateLinkSelectedBtn();
    },

    updateLinkSelectedBtn() {
        const btn = document.getElementById('inv-btn-link-selected');
        if (!btn) return;
        const count = this.selectedEventIds.size;
        if (count > 0 && this.activeInvestigationId) {
            btn.style.display = 'inline-block';
            btn.textContent = `Link ${count} Selected Event(s) to Active Inv`;
        } else {
            btn.style.display = 'none';
        }
    },

    async linkSelectedEventsToActiveInv() {
        if (!this.activeInvestigationId || this.selectedEventIds.size === 0) return;
        const eventIds = Array.from(this.selectedEventIds);
        try {
            const res = await window.api.post(`/api/investigations/${this.activeInvestigationId}/events`, {
                event_ids: eventIds,
                actor: 'SOC Analyst',
                reason: 'Linked from event explorer feed'
            });
            if (res.success) {
                UI.showToast(`Linked ${res.associated_count} events to investigation.`, 'success');
                this.selectedEventIds.clear();
                this.updateLinkSelectedBtn();
                await this.loadInvestigationDetails(this.activeInvestigationId);
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    updatePaginationControls() {
        const start = this.totalRecords === 0 ? 0 : this.currentPage * this.pageSize + 1;
        const end = Math.min((this.currentPage + 1) * this.pageSize, this.totalRecords);
        const infoEl = document.getElementById('inv-pagination-info');
        if (infoEl) infoEl.textContent = `Showing ${start}-${end} of ${UI.formatNumber(this.totalRecords)} events`;

        const prevBtn = document.getElementById('inv-prev-btn');
        const nextBtn = document.getElementById('inv-next-btn');
        if (prevBtn) prevBtn.disabled = this.currentPage === 0;
        if (nextBtn) nextBtn.disabled = end >= this.totalRecords;
    },

    changePage(delta) {
        this.currentPage = Math.max(0, this.currentPage + delta);
        this.fetchEvents();
    },

    async drillDown(eventId) {
        try {
            const res = await window.api.get(`/api/events/${eventId}`);
            if (!res.success || !res.data) throw new Error('Event not found');

            const ev = res.data;
            const evidenceJson = JSON.stringify(ev.evidence || {}, null, 2);
            const metadataJson = JSON.stringify(ev.capture_metadata || {}, null, 2);

            const modalContent = `
                <div style="display: flex; flex-direction: column; gap: 12px;">
                    <div style="display: flex; justify-content: space-between;">
                        <div><strong>Event ID:</strong> <code>${ev.event_id}</code></div>
                        <div><strong>Timestamp:</strong> ${UI.formatDateTime(ev.timestamp)}</div>
                    </div>
                    <div style="display: flex; gap: 10px; flex-wrap: wrap;">
                        <div>${UI.renderSeverityBadge(ev.severity)}</div>
                        <div>${UI.renderDecisionBadge(ev.decision)}</div>
                        <div><span class="badge badge-info">${ev.capture_source}</span></div>
                        <div><strong>Score:</strong> <code>${Number(ev.anomaly_score).toFixed(6)}</code></div>
                    </div>
                    <div style="background: rgba(10, 17, 40, 0.5); padding: 12px; border-radius: 4px; border: 1px solid var(--border-color);">
                        <strong>Forensic Reason:</strong><br>
                        <span style="color: var(--text-bright);">${ev.forensic_reason}</span>
                    </div>
                    <div>
                        <strong>Arbitration Context:</strong> ${ev.decision} 
                        (${ev.is_suppressed ? '<span style="color: #60a5fa;">Suppressed false alarm via Level B Channel Context</span>' : '<span style="color: #f87171;">Actionable Security Alert</span>'})
                    </div>
                    <div>
                        <strong>Triggering Evidence & Features:</strong>
                        <pre style="background: var(--bg-base); padding: 10px; border-radius: 4px; font-size: 11px; max-height: 120px; overflow-y: auto;">${evidenceJson}</pre>
                    </div>
                    <div>
                        <strong>Capture Metadata:</strong>
                        <pre style="background: var(--bg-base); padding: 10px; border-radius: 4px; font-size: 11px; max-height: 100px; overflow-y: auto;">${metadataJson}</pre>
                    </div>
                </div>
            `;
            UI.showModal('Event Forensic Drill-Down', modalContent);
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    // ==========================================
    // TAB 4: EVIDENCE & CHAIN OF CUSTODY
    // ==========================================

    async loadEvidence() {
        const tbody = document.getElementById('inv-evidence-tbody');
        if (!tbody || !this.activeInvestigationId) return;

        try {
            const res = await window.api.get(`/api/investigations/${this.activeInvestigationId}/evidence`);
            const items = (res && res.data) || [];

            if (items.length === 0) {
                tbody.innerHTML = `<tr><td colspan="8" class="text-center" style="padding: 30px; color: var(--text-muted);">No evidence files registered for this investigation.</td></tr>`;
                return;
            }

            tbody.innerHTML = items.map(ev => `
                <tr>
                    <td><code>${ev.evidence_id}</code></td>
                    <td>
                        <strong>${ev.title}</strong><br>
                        <span style="font-size: 11px; color: var(--text-muted);">${ev.source_filename || ''}</span>
                    </td>
                    <td><span class="badge badge-info">${ev.evidence_type}</span></td>
                    <td>${UI.formatBytes ? UI.formatBytes(ev.file_size_bytes) : ev.file_size_bytes + ' B'}</td>
                    <td>
                        <code style="font-size: 11px;" title="${ev.sha256_hash}">${ev.sha256_hash.substring(0, 16)}...</code>
                    </td>
                    <td>
                        ${ev.is_verified 
                            ? '<span class="badge badge-low">✓ VERIFIED</span>' 
                            : '<span class="badge badge-critical">⚠ TAMPERED / INVALID</span>'}
                    </td>
                    <td>${UI.formatDateTime(ev.uploaded_at)}</td>
                    <td>
                        <div style="display: flex; gap: 6px;">
                            <button class="btn btn-secondary btn-sm" onclick="AnomalyInvestigationPage.verifyEvidence('${ev.evidence_id}')">Verify</button>
                            <button class="btn btn-secondary btn-sm" onclick="AnomalyInvestigationPage.viewCustodyHistory('${ev.evidence_id}')">Custody</button>
                            <a class="btn btn-primary btn-sm" href="/api/evidence/${ev.evidence_id}/download" download>Download</a>
                        </div>
                    </td>
                </tr>
            `).join('');
        } catch (e) {
            tbody.innerHTML = `<tr><td colspan="8" style="color: var(--severity-critical); text-align: center;">Error: ${e.message}</td></tr>`;
        }
    },

    async verifyEvidence(evidenceId) {
        try {
            const res = await window.api.post(`/api/evidence/${evidenceId}/verify`, { actor: 'SOC Analyst' });
            if (res.success && res.data) {
                if (res.data.is_verified) {
                    UI.showToast(`SHA-256 Verified: ${res.data.actual_hash.substring(0, 12)}... [MATCH]`, 'success');
                } else {
                    UI.showToast(`INTEGRITY WARNING: Hash mismatch or file altered!`, 'error');
                }
                this.loadEvidence();
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    async viewCustodyHistory(evidenceId) {
        try {
            const res = await window.api.get(`/api/evidence/${evidenceId}`);
            if (!res.success || !res.data) throw new Error('Failed to load evidence');
            const ev = res.data;
            const custody = ev.chain_of_custody || [];
            const versions = ev.versions || [];

            const custodyRows = custody.map(c => `
                <tr>
                    <td>${UI.formatDateTime(c.timestamp)}</td>
                    <td><span class="badge badge-info">${c.action}</span></td>
                    <td>${c.actor}</td>
                    <td><code>${(c.sha256_snapshot || '').substring(0, 12)}...</code></td>
                    <td>${c.verification_status === 'VERIFIED_MATCH' ? '<span style="color: #10b981;">Match</span>' : '<span style="color: #ef4444;">Mismatch</span>'}</td>
                    <td>${c.notes || ''}</td>
                </tr>
            `).join('');

            const content = `
                <div style="display: flex; flex-direction: column; gap: 14px;">
                    <div><strong>Evidence:</strong> ${ev.title} (<code>${ev.evidence_id}</code>)</div>
                    <div><strong>Current SHA-256:</strong> <code>${ev.sha256_hash}</code></div>
                    <div><strong>Versions Registered:</strong> ${versions.length}</div>
                    
                    <h4 style="margin-top: 10px; margin-bottom: 4px;">Append-Only Chain of Custody</h4>
                    <div class="table-responsive">
                        <table class="data-table" style="font-size: 12px;">
                            <thead>
                                <tr><th>Timestamp</th><th>Action</th><th>Actor</th><th>SHA-256</th><th>Status</th><th>Notes</th></tr>
                            </thead>
                            <tbody>${custodyRows}</tbody>
                        </table>
                    </div>
                </div>
            `;
            UI.showModal('Evidence Chain of Custody & Versions', content);
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    // ==========================================
    // TAB 5: HYPOTHESES & ATTRIBUTION
    // ==========================================

    async loadHypotheses() {
        const container = document.getElementById('inv-hypotheses-container');
        if (!container || !this.activeInvestigationId) return;

        try {
            const res = await window.api.get(`/api/investigations/${this.activeInvestigationId}/hypotheses`);
            const items = (res && res.data) || [];

            if (items.length === 0) {
                container.innerHTML = `<div style="text-align: center; color: var(--text-muted); padding: 30px;">No attack hypotheses formulated. Click "Propose Hypothesis" to begin structured attribution.</div>`;
                return;
            }

            container.innerHTML = items.map(h => {
                const confBadge = (h.confidence_level === 'HIGH') ? 'badge-critical' :
                                  (h.confidence_level === 'MODERATE') ? 'badge-high' :
                                  (h.confidence_level === 'LOW') ? 'badge-medium' : 'badge-info';

                const links = h.evidence_links || [];
                const linksHtml = links.length ? links.map(l => `
                    <div style="display: flex; justify-content: space-between; font-size: 11px; padding: 4px 8px; background: rgba(15, 23, 42, 0.4); border-radius: 3px;">
                        <span>
                            <strong style="color: ${l.relation_type === 'SUPPORTS' ? '#10b981' : '#ef4444'};">${l.relation_type}:</strong>
                            ${l.evidence_title ? `Evidence: ${l.evidence_title}` : `Event: ${l.event_detector} (${l.event_decision})`}
                            ${l.reasoning ? ` - <em>${l.reasoning}</em>` : ''}
                        </span>
                        <button class="btn btn-sm" style="padding: 1px 6px; font-size: 10px; color: var(--text-muted);" onclick="AnomalyInvestigationPage.removeHypothesisLink('${l.link_id}', '${h.hypothesis_id}')">✕</button>
                    </div>
                `).join('') : '<div style="color: var(--text-muted); font-size: 11px;">No corroborating evidence linked.</div>';

                return `
                    <div class="card" style="border-left: 4px solid var(--primary-color);">
                        <div class="card-header" style="display: flex; justify-content: space-between; align-items: center;">
                            <div>
                                <strong style="font-size: 14px; color: var(--text-bright);">${h.title}</strong>
                                <span class="badge badge-info" style="margin-left: 8px;">${h.attack_family}</span>
                                <span class="badge ${confBadge}" style="margin-left: 4px;">CONFIDENCE: ${h.confidence_level}</span>
                                <span class="badge badge-low" style="margin-left: 4px;">STATUS: ${h.status}</span>
                            </div>
                            <div style="display: flex; gap: 6px;">
                                <button class="btn btn-secondary btn-sm" onclick="AnomalyInvestigationPage.showLinkEvidenceModal('${h.hypothesis_id}')">🔗 Link Evidence</button>
                                <button class="btn btn-primary btn-sm" onclick="AnomalyInvestigationPage.showFinalizeVerdictModal('${h.hypothesis_id}')">⚖️ Finalize Verdict</button>
                            </div>
                        </div>
                        <div class="card-body">
                            <p style="font-size: 13px; color: var(--text-base); margin-bottom: 10px;">${h.statement}</p>
                            
                            <div style="background: rgba(10, 17, 40, 0.4); padding: 10px; border-radius: 4px; margin-bottom: 10px; font-size: 12px;">
                                <strong>Attribution Rationale:</strong><br>
                                <span style="color: var(--text-muted);">${h.verdict_rationale || 'Awaiting evidence correlation.'}</span>
                            </div>

                            <div>
                                <strong style="font-size: 11px; text-transform: uppercase; color: var(--text-muted);">Corroborating Evidence Links:</strong>
                                <div style="display: flex; flex-direction: column; gap: 4px; margin-top: 6px;">
                                    ${linksHtml}
                                </div>
                            </div>
                        </div>
                    </div>
                `;
            }).join('');
        } catch (e) {
            container.innerHTML = `<div style="color: var(--severity-critical); text-align: center;">Error: ${e.message}</div>`;
        }
    },

    async removeHypothesisLink(linkId, hypothesisId) {
        try {
            const res = await window.api.delete(`/api/hypotheses/links/${linkId}`);
            if (res.success) {
                UI.showToast('Link removed', 'success');
                this.loadHypotheses();
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    // ==========================================
    // TAB 6: ANALYST NOTES
    // ==========================================

    async loadNotes() {
        const container = document.getElementById('inv-notes-container');
        if (!container || !this.activeInvestigationId) return;

        try {
            const res = await window.api.get(`/api/investigations/${this.activeInvestigationId}/notes`);
            const notes = (res && res.data) || [];

            if (notes.length === 0) {
                container.innerHTML = `<div style="text-align: center; color: var(--text-muted); padding: 30px;">No notes recorded yet.</div>`;
                return;
            }

            container.innerHTML = notes.map(n => `
                <div class="card" style="border-left: 4px solid ${n.is_pinned ? '#f59e0b' : 'var(--border-color)'};">
                    <div class="card-header" style="display: flex; justify-content: space-between;">
                        <div>
                            <strong>${n.title}</strong>
                            ${n.is_pinned ? '<span class="badge badge-medium" style="margin-left: 6px;">📌 PINNED</span>' : ''}
                            <span style="font-size: 11px; color: var(--text-muted); margin-left: 8px;">by ${n.author}</span>
                        </div>
                        <div style="font-size: 11px; color: var(--text-muted);">
                            ${UI.formatDateTime(n.updated_at)}
                            <button class="btn btn-secondary btn-sm" style="margin-left: 8px;" onclick="AnomalyInvestigationPage.editNoteModal('${n.note_id}')">Edit</button>
                        </div>
                    </div>
                    <div class="card-body">
                        <div style="white-space: pre-wrap; font-size: 13px;">${n.content}</div>
                    </div>
                </div>
            `).join('');
        } catch (e) {
            container.innerHTML = `<div style="color: var(--severity-critical); text-align: center;">Error: ${e.message}</div>`;
        }
    },

    // ==========================================
    // TAB 7: REPORTS (JSON & CSV)
    // ==========================================

    async loadReports() {
        const tbody = document.getElementById('inv-reports-tbody');
        if (!tbody || !this.activeInvestigationId) return;

        try {
            const res = await window.api.get(`/api/investigations/${this.activeInvestigationId}/reports`);
            const reports = (res && res.data) || [];

            if (reports.length === 0) {
                tbody.innerHTML = `<tr><td colspan="8" class="text-center" style="padding: 30px; color: var(--text-muted);">No report snapshots generated yet. Click "Generate Report" above.</td></tr>`;
                return;
            }

            tbody.innerHTML = reports.map(r => `
                <tr>
                    <td><code>${r.report_id}</code></td>
                    <td><strong>${r.title}</strong></td>
                    <td><span class="badge badge-info">${r.report_type}</span></td>
                    <td><span class="badge ${r.file_format === 'JSON' ? 'badge-low' : 'badge-medium'}">${r.file_format}</span></td>
                    <td>${UI.formatDateTime(r.generated_at)}</td>
                    <td>${r.generated_by}</td>
                    <td><code>${(r.sha256_hash || '').substring(0, 16)}...</code></td>
                    <td>
                        <a class="btn btn-primary btn-sm" href="/api/reports/${r.report_id}/download" download>📥 Download</a>
                    </td>
                </tr>
            `).join('');
        } catch (e) {
            tbody.innerHTML = `<tr><td colspan="8" style="color: var(--severity-critical); text-align: center;">Error: ${e.message}</td></tr>`;
        }
    },

    // ==========================================
    // TAB 8: AUDIT HISTORY
    // ==========================================

    async loadAuditHistory() {
        const tbody = document.getElementById('inv-audit-tbody');
        if (!tbody || !this.activeInvestigationId) return;

        try {
            const res = await window.api.get(`/api/investigations/${this.activeInvestigationId}/history`);
            const logs = (res && res.data && res.data.audit_log) || [];

            if (logs.length === 0) {
                tbody.innerHTML = `<tr><td colspan="6" class="text-center" style="padding: 30px; color: var(--text-muted);">No audit events logged.</td></tr>`;
                return;
            }

            tbody.innerHTML = logs.map(a => `
                <tr>
                    <td>${UI.formatDateTime(a.timestamp)}</td>
                    <td><strong>${a.actor}</strong></td>
                    <td><code>${a.action}</code></td>
                    <td><span class="badge badge-info">${a.entity_type}</span></td>
                    <td><code>${a.entity_id || '-'}</code></td>
                    <td style="font-size: 11px;">${JSON.stringify(a.details || {})}</td>
                </tr>
            `).join('');
        } catch (e) {
            tbody.innerHTML = `<tr><td colspan="6" style="color: var(--severity-critical); text-align: center;">Error: ${e.message}</td></tr>`;
        }
    },

    // ==========================================
    // MODALS & ACTIONS
    // ==========================================

    showCreateInvestigationModal() {
        const content = `
            <form id="form-create-inv">
                <div class="form-group">
                    <label class="form-label">Investigation Title *</label>
                    <input type="text" id="modal-inv-title" class="form-control" required placeholder="e.g. Excessive 802.11 Deauth Burst Investigation">
                </div>
                <div class="form-group">
                    <label class="form-label">Description</label>
                    <textarea id="modal-inv-desc" class="form-control" rows="3" placeholder="Context, preliminary observations, or trigger alerts..."></textarea>
                </div>
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px;">
                    <div class="form-group">
                        <label class="form-label">Severity</label>
                        <select id="modal-inv-sev" class="form-select">
                            <option value="CRITICAL">Critical</option>
                            <option value="HIGH">High</option>
                            <option value="MEDIUM" selected>Medium</option>
                            <option value="LOW">Low</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label class="form-label">Priority</label>
                        <select id="modal-inv-prio" class="form-select">
                            <option value="URGENT">Urgent</option>
                            <option value="HIGH">High</option>
                            <option value="MEDIUM" selected>Medium</option>
                            <option value="LOW">Low</option>
                        </select>
                    </div>
                </div>
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px;">
                    <div class="form-group">
                        <label class="form-label">Lead Analyst</label>
                        <input type="text" id="modal-inv-analyst" class="form-control" value="SOC Analyst">
                    </div>
                    <div class="form-group">
                        <label class="form-label">Assigned Team</label>
                        <input type="text" id="modal-inv-team" class="form-control" value="SOC Tier 2">
                    </div>
                </div>
                <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 14px;">
                    <button type="button" class="btn btn-secondary" onclick="UI.hideModal()">Cancel</button>
                    <button type="submit" class="btn btn-primary">Create Investigation</button>
                </div>
            </form>
        `;
        UI.showModal('Create Security Investigation', content);

        document.getElementById('form-create-inv').addEventListener('submit', async (e) => {
            e.preventDefault();
            const payload = {
                title: document.getElementById('modal-inv-title').value.trim(),
                description: document.getElementById('modal-inv-desc').value.trim(),
                severity: document.getElementById('modal-inv-sev').value,
                priority: document.getElementById('modal-inv-prio').value,
                lead_analyst: document.getElementById('modal-inv-analyst').value.trim(),
                assigned_team: document.getElementById('modal-inv-team').value.trim(),
                actor: 'SOC Analyst'
            };
            try {
                const res = await window.api.post('/api/investigations', payload);
                if (res.success && res.data) {
                    UI.showToast('Investigation created!', 'success');
                    UI.hideModal();
                    await this.loadInvestigationList(res.data.investigation_id);
                }
            } catch (err) {
                UI.showToast(err.message, 'error');
            }
        });
    },

    showCorrelationModal() {
        const content = `
            <form id="form-run-corr">
                <div style="font-size: 12px; color: var(--text-muted); margin-bottom: 12px;">
                    Groups unlinked and related security events across temporal sliding windows and transmitter entities without mutating source events.
                </div>
                <div class="form-group">
                    <label class="form-label">Time Window (Seconds)</label>
                    <input type="number" id="corr-window" class="form-control" value="60" min="5" max="3600">
                </div>
                <div class="form-group">
                    <label class="form-label">Transmitter MAC Filter (Optional)</label>
                    <input type="text" id="corr-tx" class="form-control" placeholder="e.g. 00:14:6c:7e:40:80">
                </div>
                <div class="form-group">
                    <label class="form-label"><input type="checkbox" id="corr-suppressed" checked> Include Suppressed Events</label>
                </div>
                <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 14px;">
                    <button type="button" class="btn btn-secondary" onclick="UI.hideModal()">Cancel</button>
                    <button type="submit" class="btn btn-primary">Run Correlation Engine</button>
                </div>
            </form>
            <div id="corr-results-container" style="margin-top: 16px; max-height: 250px; overflow-y: auto;"></div>
        `;
        UI.showModal('Event Correlation Engine', content);

        document.getElementById('form-run-corr').addEventListener('submit', async (e) => {
            e.preventDefault();
            const resContainer = document.getElementById('corr-results-container');
            resContainer.innerHTML = 'Analyzing and clustering events...';

            try {
                const payload = {
                    time_window_sec: parseFloat(document.getElementById('corr-window').value),
                    transmitter: document.getElementById('corr-tx').value.trim() || null,
                    include_suppressed: document.getElementById('corr-suppressed').checked
                };
                const res = await window.api.post('/api/investigations/correlate', payload);
                const clusters = (res && res.data) || [];

                if (clusters.length === 0) {
                    resContainer.innerHTML = '<div style="color: var(--text-muted); text-align: center; padding: 20px;">No correlated clusters found matching parameters.</div>';
                    return;
                }

                resContainer.innerHTML = clusters.map((c, i) => `
                    <div style="background: rgba(15, 23, 42, 0.4); border-left: 3px solid #f59e0b; padding: 10px; border-radius: 4px; margin-bottom: 8px;">
                        <div style="display: flex; justify-content: space-between;">
                            <strong>${c.recommended_title}</strong>
                            <span class="badge ${c.recommended_severity === 'CRITICAL' ? 'badge-critical' : 'badge-medium'}">${c.recommended_severity}</span>
                        </div>
                        <div style="font-size: 11px; color: var(--text-muted); margin-top: 4px;">
                            Entity: <code>${c.entity}</code> &bull; Events: ${c.event_count} &bull; Window: ${c.time_window.duration_sec}s
                        </div>
                        <div style="margin-top: 6px;">
                            <button class="btn btn-sm btn-primary" onclick="AnomalyInvestigationPage.createInvFromCluster(${i})">Create Investigation from Cluster</button>
                        </div>
                    </div>
                `).join('');

                window._lastClusters = clusters;
            } catch (err) {
                resContainer.innerHTML = `<div style="color: var(--severity-critical);">Error: ${err.message}</div>`;
            }
        });
    },

    async createInvFromCluster(clusterIdx) {
        const cluster = window._lastClusters && window._lastClusters[clusterIdx];
        if (!cluster) return;

        try {
            const res = await window.api.post('/api/investigations', {
                title: cluster.recommended_title,
                description: `Correlated cluster for entity ${cluster.entity} spanning ${cluster.time_window.duration_sec}s.`,
                severity: cluster.recommended_severity,
                priority: cluster.recommended_severity === 'CRITICAL' ? 'URGENT' : 'HIGH',
                event_ids: cluster.event_ids,
                actor: 'Correlation Engine'
            });
            if (res.success && res.data) {
                UI.showToast('Investigation created from cluster!', 'success');
                UI.hideModal();
                await this.loadInvestigationList(res.data.investigation_id);
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    showUploadEvidenceModal() {
        if (!this.activeInvestigationId) return;

        const content = `
            <form id="form-upload-evidence">
                <div class="form-group">
                    <label class="form-label">Evidence Title *</label>
                    <input type="text" id="modal-ev-title" class="form-control" required placeholder="e.g. Frame Capture Extract">
                </div>
                <div class="form-group">
                    <label class="form-label">Evidence Type</label>
                    <select id="modal-ev-type" class="form-select">
                        <option value="PCAP_SAMPLE">PCAP_SAMPLE (Packet Capture)</option>
                        <option value="CSV_FRAME_LOG">CSV_FRAME_LOG (Frame Log)</option>
                        <option value="FEATURE_VECTOR">FEATURE_VECTOR (Feature Payload)</option>
                        <option value="HOST_LOG">HOST_LOG (Host Flow Log)</option>
                        <option value="FORENSIC_EXTRACT">FORENSIC_EXTRACT</option>
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label">Upload File OR Paste Content</label>
                    <input type="file" id="modal-ev-file" class="form-control" style="margin-bottom: 8px;">
                    <textarea id="modal-ev-content" class="form-control" rows="3" placeholder="Or paste hex / text / JSON payload content directly..."></textarea>
                </div>
                <div class="form-group">
                    <label class="form-label">Description / Collection Notes</label>
                    <input type="text" id="modal-ev-desc" class="form-control" placeholder="Source interface, collector identity, or pcap filter">
                </div>
                <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 14px;">
                    <button type="button" class="btn btn-secondary" onclick="UI.hideModal()">Cancel</button>
                    <button type="submit" class="btn btn-primary">Ingest & Verify SHA-256</button>
                </div>
            </form>
        `;
        UI.showModal('Ingest Forensic Evidence', content);

        document.getElementById('form-upload-evidence').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fileInput = document.getElementById('modal-ev-file');
            const file = fileInput.files[0];
            const content = document.getElementById('modal-ev-content').value;

            if (!file && !content) {
                UI.showToast('Please select a file or enter content.', 'warning');
                return;
            }

            try {
                let res;
                if (file) {
                    const formData = new FormData();
                    formData.append('file', file);
                    formData.append('title', document.getElementById('modal-ev-title').value.trim());
                    formData.append('evidence_type', document.getElementById('modal-ev-type').value);
                    formData.append('description', document.getElementById('modal-ev-desc').value.trim());
                    formData.append('uploaded_by', 'SOC Analyst');

                    const response = await fetch(`/api/investigations/${this.activeInvestigationId}/evidence`, {
                        method: 'POST',
                        body: formData
                    });
                    res = await response.json();
                } else {
                    res = await window.api.post(`/api/investigations/${this.activeInvestigationId}/evidence`, {
                        title: document.getElementById('modal-ev-title').value.trim(),
                        evidence_type: document.getElementById('modal-ev-type').value,
                        content: content,
                        filename: 'evidence_payload.txt',
                        description: document.getElementById('modal-ev-desc').value.trim(),
                        uploaded_by: 'SOC Analyst'
                    });
                }

                if (res.success) {
                    UI.showToast('Evidence ingested and cryptographically verified.', 'success');
                    UI.hideModal();
                    this.loadEvidence();
                    this.loadInvestigationDetails(this.activeInvestigationId);
                } else {
                    UI.showToast(res.error || 'Failed to ingest evidence', 'error');
                }
            } catch (err) {
                UI.showToast(err.message, 'error');
            }
        });
    },

    showProposeHypothesisModal() {
        if (!this.activeInvestigationId) return;

        const content = `
            <form id="form-propose-hyp">
                <div class="form-group">
                    <label class="form-label">Hypothesis Title *</label>
                    <input type="text" id="modal-hyp-title" class="form-control" required placeholder="e.g. Rogue AP Disassociation Flood Attack">
                </div>
                <div class="form-group">
                    <label class="form-label">Suspected Attack Family</label>
                    <select id="modal-hyp-family" class="form-select">
                        <option value="DEAUTH_FLOOD">DEAUTH_FLOOD (802.11 Deauth)</option>
                        <option value="DISAS_FLOOD">DISAS_FLOOD (802.11 Disassociation)</option>
                        <option value="MANAGEMENT_BURST">MANAGEMENT_BURST</option>
                        <option value="EVIL_TWIN">EVIL_TWIN (Rogue AP Impersonation)</option>
                        <option value="KRACK_ATTACK">KRACK_ATTACK (Key Reinstallation)</option>
                        <option value="RTS_CTS_FLOOD">RTS_CTS_FLOOD (Virtual Jamming)</option>
                        <option value="PORT_SCAN">PORT_SCAN (L4 Reconnaissance)</option>
                        <option value="SYN_FLOOD">SYN_FLOOD (TCP Flooding)</option>
                        <option value="INSUFFICIENT_EVIDENCE_FOR_ATTRIBUTION" selected>INSUFFICIENT_EVIDENCE_FOR_ATTRIBUTION (Conservative)</option>
                        <option value="UNKNOWN">UNKNOWN</option>
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label">Statement of Hypothesis *</label>
                    <textarea id="modal-hyp-statement" class="form-control" rows="3" required placeholder="Detail the observed anomaly signatures and working theory..."></textarea>
                </div>
                <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 14px;">
                    <button type="button" class="btn btn-secondary" onclick="UI.hideModal()">Cancel</button>
                    <button type="submit" class="btn btn-primary">Propose Hypothesis</button>
                </div>
            </form>
        `;
        UI.showModal('Propose Attack Hypothesis', content);

        document.getElementById('form-propose-hyp').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const res = await window.api.post(`/api/investigations/${this.activeInvestigationId}/hypotheses`, {
                    title: document.getElementById('modal-hyp-title').value.trim(),
                    attack_family: document.getElementById('modal-hyp-family').value,
                    statement: document.getElementById('modal-hyp-statement').value.trim(),
                    confidence_level: 'LOW',
                    created_by: 'SOC Analyst'
                });
                if (res.success) {
                    UI.showToast('Hypothesis proposed!', 'success');
                    UI.hideModal();
                    this.loadHypotheses();
                    this.loadInvestigationDetails(this.activeInvestigationId);
                }
            } catch (err) {
                UI.showToast(err.message, 'error');
            }
        });
    },

    async showLinkEvidenceModal(hypothesisId) {
        if (!this.activeInvestigationId) return;

        // Fetch evidence list and linked events
        const evRes = await window.api.get(`/api/investigations/${this.activeInvestigationId}/evidence`);
        const evList = (evRes && evRes.data) || [];

        const evOptions = evList.map(e => `
            <option value="${e.evidence_id}">[Evidence] ${e.title} (${e.evidence_type})</option>
        `).join('');

        const content = `
            <form id="form-link-ev">
                <div class="form-group">
                    <label class="form-label">Select Evidence Item</label>
                    <select id="modal-link-evid" class="form-select">
                        <option value="">-- None / Link by Event ID instead --</option>
                        ${evOptions}
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label">Or Event ID</label>
                    <input type="text" id="modal-link-eventid" class="form-control" placeholder="e.g. EVT-...">
                </div>
                <div class="form-group">
                    <label class="form-label">Relation Type</label>
                    <select id="modal-link-rel" class="form-select">
                        <option value="SUPPORTS" selected>SUPPORTS (Corroborates hypothesis)</option>
                        <option value="CONTRADICTS">CONTRADICTS (Refutes hypothesis)</option>
                        <option value="NEUTRAL">NEUTRAL</option>
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label">Weight</label>
                    <input type="number" id="modal-link-weight" class="form-control" value="1.0" step="0.1" min="0.1" max="10">
                </div>
                <div class="form-group">
                    <label class="form-label">Reasoning / Technical Justification</label>
                    <input type="text" id="modal-link-reason" class="form-control" placeholder="e.g. Deauth reason code 7 observed repeatedly in packet trace">
                </div>
                <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 14px;">
                    <button type="button" class="btn btn-secondary" onclick="UI.hideModal()">Cancel</button>
                    <button type="submit" class="btn btn-primary">Link to Hypothesis</button>
                </div>
            </form>
        `;
        UI.showModal('Link Corroborating Evidence', content);

        document.getElementById('form-link-ev').addEventListener('submit', async (e) => {
            e.preventDefault();
            const evid = document.getElementById('modal-link-evid').value || null;
            const eventid = document.getElementById('modal-link-eventid').value.trim() || null;

            if (!evid && !eventid) {
                UI.showToast('Select an evidence item or enter an event ID.', 'warning');
                return;
            }

            try {
                const res = await window.api.post(`/api/hypotheses/${hypothesisId}/link`, {
                    evidence_id: evid,
                    event_id: eventid,
                    relation_type: document.getElementById('modal-link-rel').value,
                    weight: parseFloat(document.getElementById('modal-link-weight').value),
                    reasoning: document.getElementById('modal-link-reason').value.trim(),
                    actor: 'SOC Analyst'
                });
                if (res.success) {
                    UI.showToast('Evidence linked and attribution re-evaluated.', 'success');
                    UI.hideModal();
                    this.loadHypotheses();
                }
            } catch (err) {
                UI.showToast(err.message, 'error');
            }
        });
    },

    showFinalizeVerdictModal(hypothesisId) {
        const content = `
            <form id="form-finalize-verdict">
                <div class="form-group">
                    <label class="form-label">Final Status</label>
                    <select id="modal-verdict-status" class="form-select">
                        <option value="VALIDATED">VALIDATED (Confirmed by evidence)</option>
                        <option value="REFUTED">REFUTED (Disproven by evidence)</option>
                        <option value="INCONCLUSIVE" selected>INCONCLUSIVE (Insufficient evidence)</option>
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label">Verdict Rationale *</label>
                    <textarea id="modal-verdict-rationale" class="form-control" rows="3" required placeholder="Explain why evidence supports or refutes this hypothesis..."></textarea>
                </div>
                <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 14px;">
                    <button type="button" class="btn btn-secondary" onclick="UI.hideModal()">Cancel</button>
                    <button type="submit" class="btn btn-primary">Finalize Verdict</button>
                </div>
            </form>
        `;
        UI.showModal('Finalize Hypothesis Attribution Verdict', content);

        document.getElementById('form-finalize-verdict').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const res = await window.api.post(`/api/hypotheses/${hypothesisId}/decision`, {
                    status: document.getElementById('modal-verdict-status').value,
                    verdict_rationale: document.getElementById('modal-verdict-rationale').value.trim(),
                    actor: 'SOC Analyst'
                });
                if (res.success) {
                    UI.showToast('Hypothesis verdict finalized!', 'success');
                    UI.hideModal();
                    this.loadHypotheses();
                }
            } catch (err) {
                UI.showToast(err.message, 'error');
            }
        });
    },

    showGenerateReportModal() {
        if (!this.activeInvestigationId) return;

        const content = `
            <form id="form-gen-report">
                <div class="form-group">
                    <label class="form-label">Report Title *</label>
                    <input type="text" id="modal-rep-title" class="form-control" required value="Forensic Incident Report - ${this.activeInvestigationId}">
                </div>
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px;">
                    <div class="form-group">
                        <label class="form-label">Report Type</label>
                        <select id="modal-rep-type" class="form-select">
                            <option value="FULL_FORENSIC" selected>FULL_FORENSIC (Comprehensive)</option>
                            <option value="EXECUTIVE_SUMMARY">EXECUTIVE_SUMMARY</option>
                            <option value="TECHNICAL_TIMELINE">TECHNICAL_TIMELINE</option>
                            <option value="CHAIN_OF_CUSTODY">CHAIN_OF_CUSTODY</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label class="form-label">File Format (Zero PDF)</label>
                        <select id="modal-rep-format" class="form-select">
                            <option value="JSON" selected>JSON (Machine-Readable Snapshot)</option>
                            <option value="CSV">CSV (Tabular Spreadsheet)</option>
                        </select>
                    </div>
                </div>
                <div class="form-group">
                    <label class="form-label">Analyst Summary Notes</label>
                    <textarea id="modal-rep-notes" class="form-control" rows="2" placeholder="Optional comments to embed in snapshot header..."></textarea>
                </div>
                <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 14px;">
                    <button type="button" class="btn btn-secondary" onclick="UI.hideModal()">Cancel</button>
                    <button type="submit" class="btn btn-primary">Generate Immutable Report</button>
                </div>
            </form>
        `;
        UI.showModal('Generate Forensic Report Snapshot', content);

        document.getElementById('form-gen-report').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const res = await window.api.post(`/api/investigations/${this.activeInvestigationId}/reports`, {
                    title: document.getElementById('modal-rep-title').value.trim(),
                    report_type: document.getElementById('modal-rep-type').value,
                    file_format: document.getElementById('modal-rep-format').value,
                    notes: document.getElementById('modal-rep-notes').value.trim(),
                    generated_by: 'SOC Analyst'
                });
                if (res.success && res.data) {
                    UI.showToast(`Report generated with SHA-256: ${res.data.sha256_hash.substring(0, 12)}...`, 'success');
                    UI.hideModal();
                    this.switchTab('reports');
                    this.loadInvestigationDetails(this.activeInvestigationId);
                }
            } catch (err) {
                UI.showToast(err.message, 'error');
            }
        });
    },

    showAddNoteModal() {
        if (!this.activeInvestigationId) return;

        const content = `
            <form id="form-add-note">
                <div class="form-group">
                    <label class="form-label">Note Title *</label>
                    <input type="text" id="modal-note-title" class="form-control" required placeholder="e.g. Frame payload analysis notes">
                </div>
                <div class="form-group">
                    <label class="form-label">Content *</label>
                    <textarea id="modal-note-content" class="form-control" rows="4" required placeholder="Observation notes..."></textarea>
                </div>
                <div class="form-group">
                    <label><input type="checkbox" id="modal-note-pin"> Pin this note to top</label>
                </div>
                <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 14px;">
                    <button type="button" class="btn btn-secondary" onclick="UI.hideModal()">Cancel</button>
                    <button type="submit" class="btn btn-primary">Save Note</button>
                </div>
            </form>
        `;
        UI.showModal('Add Analyst Note', content);

        document.getElementById('form-add-note').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const res = await window.api.post(`/api/investigations/${this.activeInvestigationId}/notes`, {
                    title: document.getElementById('modal-note-title').value.trim(),
                    content: document.getElementById('modal-note-content').value.trim(),
                    is_pinned: document.getElementById('modal-note-pin').checked,
                    author: 'SOC Analyst'
                });
                if (res.success) {
                    UI.showToast('Note added!', 'success');
                    UI.hideModal();
                    this.loadNotes();
                    this.loadInvestigationDetails(this.activeInvestigationId);
                }
            } catch (err) {
                UI.showToast(err.message, 'error');
            }
        });
    },

    showAddTimelineModal() {
        if (!this.activeInvestigationId) return;

        const content = `
            <form id="form-add-timeline">
                <div class="form-group">
                    <label class="form-label">Milestone Title *</label>
                    <input type="text" id="modal-tl-title" class="form-control" required placeholder="e.g. Adversary IP blocked at firewall">
                </div>
                <div class="form-group">
                    <label class="form-label">Milestone Type</label>
                    <select id="modal-tl-type" class="form-select">
                        <option value="ANALYST_NOTE" selected>ANALYST_NOTE</option>
                        <option value="MITIGATION_ACTION">MITIGATION_ACTION</option>
                        <option value="EXTERNAL_INTELLIGENCE">EXTERNAL_INTELLIGENCE</option>
                        <option value="CONTAINMENT">CONTAINMENT</option>
                    </select>
                </div>
                <div class="form-group">
                    <label class="form-label">Description</label>
                    <textarea id="modal-tl-desc" class="form-control" rows="3" placeholder="Technical actions taken or timeline observations..."></textarea>
                </div>
                <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 14px;">
                    <button type="button" class="btn btn-secondary" onclick="UI.hideModal()">Cancel</button>
                    <button type="submit" class="btn btn-primary">Add Milestone</button>
                </div>
            </form>
        `;
        UI.showModal('Add Incident Milestone', content);

        document.getElementById('form-add-timeline').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const res = await window.api.post(`/api/investigations/${this.activeInvestigationId}/timeline`, {
                    title: document.getElementById('modal-tl-title').value.trim(),
                    entry_type: document.getElementById('modal-tl-type').value,
                    description: document.getElementById('modal-tl-desc').value.trim(),
                    actor: 'SOC Analyst'
                });
                if (res.success) {
                    UI.showToast('Milestone added!', 'success');
                    UI.hideModal();
                    this.loadTimeline();
                }
            } catch (err) {
                UI.showToast(err.message, 'error');
            }
        });
    },

    showEditSummaryModal() {
        if (!this.activeInvestigationId) return;
        const currentSummary = document.getElementById('inv-overview-summary-text').textContent;
        const currentVerdict = document.getElementById('inv-overview-verdict-text').textContent;

        const content = `
            <form id="form-edit-summary">
                <div class="form-group">
                    <label class="form-label">Executive Summary</label>
                    <textarea id="modal-sum-text" class="form-control" rows="5">${currentSummary === 'No summary provided yet.' ? '' : currentSummary}</textarea>
                </div>
                <div class="form-group">
                    <label class="form-label">Conclusion Verdict</label>
                    <select id="modal-sum-verdict" class="form-select">
                        <option value="CONFIRMED_MALICIOUS_DEAUTH_ATTACK">CONFIRMED_MALICIOUS_DEAUTH_ATTACK</option>
                        <option value="SUSPECTED_ROGUE_AP_BEACON_SPOOFING">SUSPECTED_ROGUE_AP_BEACON_SPOOFING</option>
                        <option value="BENIGN_ENVIRONMENTAL_BURST">BENIGN_ENVIRONMENTAL_BURST</option>
                        <option value="INSUFFICIENT_EVIDENCE_FOR_ATTRIBUTION" selected>INSUFFICIENT_EVIDENCE_FOR_ATTRIBUTION</option>
                    </select>
                </div>
                <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 14px;">
                    <button type="button" class="btn btn-secondary" onclick="UI.hideModal()">Cancel</button>
                    <button type="submit" class="btn btn-primary">Save Summary & Verdict</button>
                </div>
            </form>
        `;
        UI.showModal('Edit Investigation Summary & Verdict', content);

        document.getElementById('form-edit-summary').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const res = await window.api.patch(`/api/investigations/${this.activeInvestigationId}`, {
                    summary: document.getElementById('modal-sum-text').value.trim(),
                    conclusion_verdict: document.getElementById('modal-sum-verdict').value,
                    actor: 'SOC Analyst'
                });
                if (res.success) {
                    UI.showToast('Summary updated!', 'success');
                    UI.hideModal();
                    this.loadInvestigationDetails(this.activeInvestigationId);
                }
            } catch (err) {
                UI.showToast(err.message, 'error');
            }
        });
    }
};

window.nav.registerPageModule('anomaly-investigation', AnomalyInvestigationPage);
