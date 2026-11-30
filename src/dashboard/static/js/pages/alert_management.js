/**
 * Page Module: Advanced Alert Management Subsystem (Phase 5.9.1)
 *
 * Implements Stage C Frontend for the Wi-Fi Network Anomaly Detection SOC Platform.
 * Supports:
 * - Real-time KPI Overview
 * - Filterable, searchable, paginated Alert Queue Table
 * - Multi-tab Slide-out Alert Details Drawer
 * - Deterministic Lifecycle State Machine Controls
 * - Analyst Triage Assignment (Display Roster)
 * - Versioned Work Notes with Revision History (No Deletion)
 * - Append-Only Unified Audit History
 * - Manual Severity Override with Mandatory Rationale
 * - Phase 5.6 Forensic Investigation Escalation
 * - Operator Dev-Mode Backfill Trigger
 */

const AlertManagementPage = {
    // State
    initialized: false,
    page: 1,
    pageSize: 25,
    totalItems: 0,
    totalPages: 1,
    search: '',
    status: '',
    severity: '',
    assignee: '',
    sortBy: 'created_desc',
    selectedAlertId: null,
    activeAlert: null,
    analysts: [],
    searchDebounceTimer: null,
    activeQueueRequestId: 0,
    queueAbortController: null,
    lastSuccessfulLoadTime: null,
    hasLoadedData: false,

    /**
     * Resolves display label, badge CSS class, and explanatory title for data provenance.
     * Accurately distinguishes live host capture, PCAP replay, physical/reference Wi-Fi,
     * and synthetic simulation demo records without mutating underlying records.
     */
    getProvenanceInfo(alertOrEvent) {
        if (!alertOrEvent) return { sourceType: 'UNKNOWN', label: 'UNKNOWN', badgeClass: 'badge-idle', title: 'Unknown source' };
        const rawSource = alertOrEvent.capture_source || '';
        const eventId = alertOrEvent.event_id || '';
        const isSynth = rawSource === 'SYNTHETIC_DEMO' || eventId.startsWith('EVT-SYNTH-');
        const isAwid3 = eventId.startsWith('EVT-AWID3-');
        const isReplay = rawSource === 'PCAP_REPLAY' || eventId.startsWith('evt_replay_');
        const isHostIp = rawSource === 'HOST_IP';

        if (isSynth) {
            return {
                sourceType: 'SYNTHETIC_DEMO',
                label: 'SYNTHETIC (Simulated)',
                badgeClass: 'badge-warning',
                title: 'Synthetic simulation demo record (not real wireless capture)'
            };
        }
        if (isReplay) {
            return {
                sourceType: 'PCAP_REPLAY',
                label: 'PCAP_REPLAY',
                badgeClass: 'badge-info',
                title: 'Controlled offline PCAP replay stream'
            };
        }
        if (isHostIp) {
            return {
                sourceType: 'HOST_IP',
                label: 'HOST_IP',
                badgeClass: 'badge-normal',
                title: 'Live host managed IP capture (Ax211)'
            };
        }
        if (isAwid3 || rawSource === 'WIFI_80211') {
            return {
                sourceType: 'WIFI_80211',
                label: isAwid3 ? 'WIFI_80211 (AWID3)' : 'WIFI_80211',
                badgeClass: 'badge-info',
                title: 'Reference 802.11 dataset frame / physical interface'
            };
        }
        return {
            sourceType: rawSource || 'UNKNOWN',
            label: rawSource || 'UNKNOWN',
            badgeClass: 'badge-idle',
            title: 'Source: ' + (rawSource || 'Unspecified')
        };
    },

    /**
     * Module Entry Point
     */
    init() {
        if (this.initialized) return;
        this.initialized = true;

        this.bindEvents();
    },

    /**
     * Called by NavigationManager when the page view is activated
     */
    onPageActivated() {
        this.init();
        this.loadAnalysts();
        this.loadOverview();
        this.loadQueue();
    },

    /**
     * Bind DOM Event Handlers
     */
    bindEvents() {
        // Refresh & Backfill Buttons
        const btnRefresh = document.getElementById('alert-btn-refresh');
        if (btnRefresh) {
            btnRefresh.addEventListener('click', () => {
                this.loadOverview();
                this.loadQueue();
                UI.showToast('Alert queue and metrics refreshed.', 'info');
            });
        }

        const btnBackfill = document.getElementById('alert-btn-backfill');
        if (btnBackfill) {
            btnBackfill.addEventListener('click', () => this.handleBackfillClick());
        }

        // Filters: Search Input (debounced)
        const inputSearch = document.getElementById('alert-filter-search');
        if (inputSearch) {
            inputSearch.addEventListener('input', (e) => {
                clearTimeout(this.searchDebounceTimer);
                this.searchDebounceTimer = setTimeout(() => {
                    this.search = e.target.value.trim();
                    this.page = 1;
                    this.loadQueue();
                }, 300);
            });
        }

        // Filters: Status Select
        const selectStatus = document.getElementById('alert-filter-status');
        if (selectStatus) {
            selectStatus.addEventListener('change', (e) => {
                this.status = e.target.value;
                this.page = 1;
                this.loadQueue();
            });
        }

        // Filters: Severity Select
        const selectSeverity = document.getElementById('alert-filter-severity');
        if (selectSeverity) {
            selectSeverity.addEventListener('change', (e) => {
                this.severity = e.target.value;
                this.page = 1;
                this.loadQueue();
            });
        }

        // Filters: Assignee Select
        const selectAssignee = document.getElementById('alert-filter-assignee');
        if (selectAssignee) {
            selectAssignee.addEventListener('change', (e) => {
                this.assignee = e.target.value;
                this.page = 1;
                this.loadQueue();
            });
        }

        // Filters: Sort Order Select
        const selectSort = document.getElementById('alert-sort-order');
        if (selectSort) {
            selectSort.addEventListener('change', (e) => {
                this.sortBy = e.target.value;
                this.page = 1;
                this.loadQueue();
            });
        }

        // Retry Button
        const btnRetry = document.getElementById('alert-btn-retry');
        if (btnRetry) {
            btnRetry.addEventListener('click', () => {
                this.loadOverview();
                this.loadQueue(true);
            });
        }

        // Stale Data Retry Button
        const btnStaleRetry = document.getElementById('alert-btn-stale-retry');
        if (btnStaleRetry) {
            btnStaleRetry.addEventListener('click', () => {
                this.loadOverview();
                this.loadQueue(true);
            });
        }

        // Pagination Controls
        const btnPrev = document.getElementById('alert-btn-prev');
        if (btnPrev) {
            btnPrev.addEventListener('click', () => {
                if (this.page > 1) {
                    this.page--;
                    this.loadQueue();
                }
            });
        }

        const btnNext = document.getElementById('alert-btn-next');
        if (btnNext) {
            btnNext.addEventListener('click', () => {
                if (this.page < this.totalPages) {
                    this.page++;
                    this.loadQueue();
                }
            });
        }

        const selectPageSize = document.getElementById('alert-page-size');
        if (selectPageSize) {
            selectPageSize.addEventListener('change', (e) => {
                this.pageSize = parseInt(e.target.value, 10) || 25;
                this.page = 1;
                this.loadQueue();
            });
        }

        // Drawer Close Handlers
        const btnDrawerClose = document.getElementById('alert-drawer-close');
        if (btnDrawerClose) {
            btnDrawerClose.addEventListener('click', () => this.closeDrawer());
        }

        const drawerBackdrop = document.getElementById('alert-drawer-backdrop');
        if (drawerBackdrop) {
            drawerBackdrop.addEventListener('click', () => this.closeDrawer());
        }

        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                const drawer = document.getElementById('alert-detail-drawer');
                if (drawer && drawer.classList.contains('active')) {
                    this.closeDrawer();
                }
            }
        });

        // Drawer Tabs
        const tabBtns = document.querySelectorAll('.detail-drawer-tabs .drawer-tab-btn');
        tabBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                const targetTab = btn.getAttribute('data-tab');
                this.switchDrawerTab(targetTab);
            });
        });

        // Drawer Ownership Buttons
        const btnAssign = document.getElementById('alert-btn-do-assign');
        if (btnAssign) {
            btnAssign.addEventListener('click', () => this.handleAssignClick());
        }

        const btnUnassign = document.getElementById('alert-btn-do-unassign');
        if (btnUnassign) {
            btnUnassign.addEventListener('click', () => this.handleUnassignClick());
        }

        // Drawer Severity Override Button
        const btnOverride = document.getElementById('alert-btn-do-override');
        if (btnOverride) {
            btnOverride.addEventListener('click', () => this.handleSeverityOverrideClick());
        }

        // Drawer Note Submission Button
        const btnSaveNote = document.getElementById('alert-btn-save-note');
        if (btnSaveNote) {
            btnSaveNote.addEventListener('click', () => this.handleSaveNoteClick());
        }

        // Drawer Escalation Button
        const btnEscalate = document.getElementById('alert-btn-do-escalate');
        if (btnEscalate) {
            btnEscalate.addEventListener('click', () => this.handleEscalateClick());
        }

        // Open Linked Investigation Button
        const btnOpenInv = document.getElementById('alert-btn-open-investigation');
        if (btnOpenInv) {
            btnOpenInv.addEventListener('click', () => {
                this.closeDrawer();
                window.location.hash = '#/anomaly-investigation';
            });
        }

        // SSE Real-Time Listener (if available)
        if (window.sse) {
            window.sse.on('security_alert', () => {
                this.loadOverview();
                // Optionally refresh queue if on page 1
                if (this.page === 1) {
                    this.loadQueue(false);
                }
            });
        }
    },

    /**
     * Switch Tab inside Detail Drawer
     */
    switchDrawerTab(tabName) {
        const tabBtns = document.querySelectorAll('.detail-drawer-tabs .drawer-tab-btn');
        tabBtns.forEach(btn => {
            if (btn.getAttribute('data-tab') === tabName) {
                btn.classList.add('active');
            } else {
                btn.classList.remove('active');
            }
        });

        const tabPanes = document.querySelectorAll('.detail-drawer-body .drawer-tab-pane');
        tabPanes.forEach(pane => {
            if (pane.id === `alert-tab-pane-${tabName}`) {
                pane.style.display = 'block';
            } else {
                pane.style.display = 'none';
            }
        });

        // Dynamic tab-specific loader
        if (this.selectedAlertId) {
            if (tabName === 'notes') {
                this.loadAlertNotes(this.selectedAlertId);
            } else if (tabName === 'history') {
                this.loadAlertHistory(this.selectedAlertId);
            }
        }
    },

    /**
     * Load Overview KPI Metrics from Backend
     */
    async loadOverview() {
        try {
            const res = await window.api.get('/api/alerts/overview');
            if (res && res.success && res.data) {
                const d = res.data;
                const statusDist = d.status_distribution || {};
                const sevDist = d.severity_distribution || {};

                const newCount = d.new_count !== undefined ? d.new_count : (statusDist.NEW || 0);
                const ackCount = d.acknowledged_count !== undefined ? d.acknowledged_count : (statusDist.ACKNOWLEDGED || 0);
                const invCount = d.investigating_count !== undefined ? d.investigating_count : (statusDist.INVESTIGATING || 0);
                const resCount = d.resolved_count !== undefined ? d.resolved_count : (statusDist.RESOLVED || 0);
                const dsmCount = d.dismissed_count !== undefined ? d.dismissed_count : (statusDist.DISMISSED || 0);

                const critCount = d.critical_count !== undefined ? d.critical_count : (sevDist.CRITICAL || 0);
                const highCount = d.high_count !== undefined ? d.high_count : (sevDist.HIGH || 0);
                const medCount = d.medium_count !== undefined ? d.medium_count : (sevDist.MEDIUM || 0);
                const lowCount = d.low_count !== undefined ? d.low_count : (sevDist.LOW || 0);
                const infoCount = d.informational_count !== undefined ? d.informational_count : (sevDist.INFORMATIONAL || 0);

                // Update Overview Cards
                const elTotal = document.getElementById('alert-kpi-total');
                if (elTotal) elTotal.textContent = UI.formatNumber(d.total_alerts || 0);

                const elNew = document.getElementById('alert-kpi-new');
                if (elNew) elNew.textContent = UI.formatNumber(newCount);

                const elAck = document.getElementById('alert-kpi-acknowledged');
                if (elAck) elAck.textContent = UI.formatNumber(ackCount);

                const elInv = document.getElementById('alert-kpi-investigating');
                if (elInv) elInv.textContent = UI.formatNumber(invCount);

                const elRes = document.getElementById('alert-kpi-resolved');
                if (elRes) elRes.textContent = UI.formatNumber(resCount);

                const elDsm = document.getElementById('alert-kpi-dismissed');
                if (elDsm) elDsm.textContent = UI.formatNumber(dsmCount);

                const elUnassigned = document.getElementById('alert-kpi-unassigned');
                if (elUnassigned) elUnassigned.textContent = UI.formatNumber(d.unassigned_count || 0);

                // Update Severity Distribution Strip
                const elCrit = document.getElementById('alert-dist-critical');
                if (elCrit) elCrit.textContent = UI.formatNumber(critCount);

                const elHigh = document.getElementById('alert-dist-high');
                if (elHigh) elHigh.textContent = UI.formatNumber(highCount);

                const elMed = document.getElementById('alert-dist-medium');
                if (elMed) elMed.textContent = UI.formatNumber(medCount);

                const elLow = document.getElementById('alert-dist-low');
                if (elLow) elLow.textContent = UI.formatNumber(lowCount);

                const elInfo = document.getElementById('alert-dist-info');
                if (elInfo) elInfo.textContent = UI.formatNumber(infoCount);
            }
        } catch (err) {
            console.error('[AlertManagement] Failed to load overview metrics:', err);
        }
    },

    /**
     * Load Registered Display Analysts from Backend
     */
    async loadAnalysts() {
        try {
            const res = await window.api.get('/api/alerts/analysts');
            if (res && res.success && res.data) {
                const rawList = Array.isArray(res.data) ? res.data : (res.data.analysts || []);
                this.analysts = rawList.map(a => typeof a === 'string' ? { name: a, title: 'Analyst' } : a);

                // Populate filter select
                const filterSelect = document.getElementById('alert-filter-assignee');
                if (filterSelect) {
                    const currentVal = filterSelect.value;
                    let html = '<option value="">Assignee: All</option><option value="UNASSIGNED">UNASSIGNED</option>';
                    this.analysts.forEach(a => {
                        html += `<option value="${a.name}">${a.name} (${a.title})</option>`;
                    });
                    filterSelect.innerHTML = html;
                    filterSelect.value = currentVal;
                }

                // Populate drawer assignment select
                const assignSelect = document.getElementById('alert-assign-select');
                if (assignSelect) {
                    let html = '<option value="">Select Analyst...</option>';
                    this.analysts.forEach(a => {
                        html += `<option value="${a.name}">${a.name} — ${a.title}</option>`;
                    });
                    assignSelect.innerHTML = html;
                }
            }
        } catch (err) {
            console.error('[AlertManagement] Failed to load analysts:', err);
        }
    },

    /**
     * Load Alert Queue Table with Server-side Filters, Pagination,
     * Monotonic Request Sequence Tracking, and In-Flight Abort Control.
     */
    async loadQueue(showLoading = true) {
        const loadingEl = document.getElementById('alert-queue-loading');
        const errorEl = document.getElementById('alert-queue-error');
        const emptyEl = document.getElementById('alert-queue-empty');
        const tableWrap = document.getElementById('alert-queue-table-wrap');
        const tbody = document.getElementById('alert-queue-table-body');
        const staleBanner = document.getElementById('alert-queue-stale-banner');
        const staleMsg = document.getElementById('alert-queue-stale-msg');
        const staleTime = document.getElementById('alert-queue-stale-time');

        // Monotonic sequence request ID to eliminate out-of-order response collisions
        const requestId = ++this.activeQueueRequestId;

        // Cancel any pending in-flight request
        if (this.queueAbortController) {
            try {
                this.queueAbortController.abort();
            } catch (_) {}
        }
        this.queueAbortController = new AbortController();

        if (showLoading) {
            if (loadingEl) loadingEl.style.display = 'block';
            if (errorEl) errorEl.style.display = 'none';
            if (emptyEl) emptyEl.style.display = 'none';
            if (tableWrap) tableWrap.style.display = 'none';
            if (staleBanner) staleBanner.style.display = 'none';
        }

        try {
            // Map sort selection to sort_by and sort_order
            let sortByField = 'created_at';
            let sortOrder = 'desc';
            if (this.sortBy === 'created_asc') {
                sortByField = 'created_at';
                sortOrder = 'asc';
            } else if (this.sortBy === 'score_desc') {
                sortByField = 'anomaly_score';
                sortOrder = 'desc';
            } else if (this.sortBy === 'score_asc') {
                sortByField = 'anomaly_score';
                sortOrder = 'asc';
            }

            const offset = (this.page - 1) * this.pageSize;
            const params = {
                limit: this.pageSize,
                offset: offset,
                page: this.page,
                page_size: this.pageSize,
                sort_by: sortByField,
                sort_order: sortOrder
            };

            if (this.status) params.status = this.status;
            if (this.severity) params.severity = this.severity;
            if (this.assignee) {
                params.assigned_to = this.assignee;
                params.assignee = this.assignee;
            }
            if (this.search) params.search = this.search;

            const res = await window.api.get('/api/alerts', params, { signal: this.queueAbortController.signal });

            // Ignore responses from superseded requests
            if (requestId !== this.activeQueueRequestId) return;

            if (loadingEl) loadingEl.style.display = 'none';
            if (errorEl) errorEl.style.display = 'none';
            if (staleBanner) staleBanner.style.display = 'none';

            if (res && res.success && res.data !== undefined) {
                const items = Array.isArray(res.data) ? res.data : (res.data.items || []);
                const pagination = res.data.pagination || {};

                this.totalItems = res.total !== undefined ? res.total : (pagination.total_items !== undefined ? pagination.total_items : items.length);
                this.totalPages = Math.max(1, Math.ceil(this.totalItems / this.pageSize));

                this.updatePaginationUI();

                if (items.length === 0) {
                    if (tableWrap) tableWrap.style.display = 'none';
                    if (emptyEl) emptyEl.style.display = 'block';
                    if (tbody) tbody.innerHTML = '';
                    this.hasLoadedData = false;
                } else {
                    if (emptyEl) emptyEl.style.display = 'none';
                    if (tableWrap) tableWrap.style.display = 'block';

                    this.renderQueueTable(items, tbody);
                    this.hasLoadedData = true;
                    this.lastSuccessfulLoadTime = Date.now();
                }
            } else {
                const statusInfo = res ? (res.status || '200_UNSUCCESSFUL') : 'EMPTY_RESPONSE';
                throw new Error((res && res.error) || `Server returned unfulfilled response (${statusInfo})`);
            }
        } catch (err) {
            // Silently ignore intentional abort of superseded request
            if (err.name === 'AbortError') return;

            // Silently ignore if a newer request is already active
            if (requestId !== this.activeQueueRequestId) return;

            const httpStatus = err.status !== undefined ? err.status : 'NET_ERR';
            console.error(`[AlertManagement] Failed to query alert queue (HTTP ${httpStatus}):`, err);

            if (loadingEl) loadingEl.style.display = 'none';

            if (showLoading || !this.hasLoadedData) {
                // User action, initial load, or no valid cached data:
                // Show full error state and guarantee table is completely hidden and cleared
                if (tableWrap) tableWrap.style.display = 'none';
                if (emptyEl) emptyEl.style.display = 'none';
                if (staleBanner) staleBanner.style.display = 'none';
                if (tbody) tbody.innerHTML = '';
                this.hasLoadedData = false;

                if (errorEl) {
                    errorEl.style.display = 'block';
                    const msgEl = document.getElementById('alert-queue-error-msg');
                    if (msgEl) {
                        const detail = err.message ? `: ${err.message}` : '';
                        msgEl.textContent = `Failed to load alerts (HTTP ${httpStatus})${detail}`;
                    }
                }
            } else {
                // Background refresh failure (e.g. SSE poll) with existing verified data:
                // Retain existing table, DO NOT show conflicting full error block, surface non-intrusive stale notice
                if (errorEl) errorEl.style.display = 'none';
                if (tableWrap) tableWrap.style.display = 'block';

                if (staleBanner) {
                    staleBanner.style.display = 'flex';
                    if (staleMsg) staleMsg.textContent = `HTTP ${httpStatus}: ${err.message || 'Connection interrupted'}`;
                    if (staleTime) staleTime.textContent = this.lastSuccessfulLoadTime ? UI.formatTime(this.lastSuccessfulLoadTime) : 'earlier';
                }
            }
        }
    },

    /**
     * Render Queue Table Rows
     */
    renderQueueTable(items, tbody) {
        if (!tbody) return;

        tbody.innerHTML = items.map(alert => {
            const scoreDisplay = typeof alert.anomaly_score === 'number' 
                ? alert.anomaly_score.toFixed(4) 
                : '--';

            const statusBadge = this.renderStatusBadge(alert.status);
            const severityBadge = UI.renderSeverityBadge(alert.severity);

            // Data provenance resolution
            const prov = this.getProvenanceInfo(alert);
            const sourceBadge = `<span class="badge ${prov.badgeClass}" title="${this.escapeHtml(prov.title)}" style="font-size: 10px;">${this.escapeHtml(prov.label)}</span>`;

            const transmitter = alert.transmitter || '<span style="color: var(--text-muted);">--</span>';
            const assignee = alert.assigned_to 
                ? `<span style="font-weight: 500; color: var(--text-bright);">${this.escapeHtml(alert.assigned_to)}</span>`
                : '<span style="color: var(--text-muted); font-style: italic;">Unassigned</span>';

            const notesBadge = alert.notes_count > 0
                ? `<span class="badge badge-info" style="font-size: 10px;">${alert.notes_count}</span>`
                : '<span style="color: var(--text-muted); font-size: 11px;">0</span>';

            // Use actual explanation or forensic reason from event context
            const rawExplanation = alert.explanation || alert.forensic_reason || alert.severity_reason || 'Corroborated ATTACK_ALERT';
            const shortExpl = rawExplanation.length > 55 ? rawExplanation.substring(0, 52) + '...' : rawExplanation;

            return `
                <tr class="clickable-table-row" onclick="AlertManagementPage.openDrawer('${alert.alert_id}')">
                    <td><code style="color: var(--accent-cyan); font-weight: 700;">${alert.alert_id}</code></td>
                    <td>${severityBadge}</td>
                    <td>${statusBadge}</td>
                    <td>${sourceBadge}</td>
                    <td style="max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${this.escapeHtml(rawExplanation)}">
                        ${this.escapeHtml(shortExpl)}
                    </td>
                    <td><code style="font-family: var(--font-mono); color: #f87171;">${scoreDisplay}</code></td>
                    <td><code style="font-size: 11px;">${transmitter}</code></td>
                    <td>${assignee}</td>
                    <td style="text-align: center;">${notesBadge}</td>
                    <td style="font-size: 11px; color: var(--text-muted);">${UI.formatDateTime(alert.created_at)}</td>
                    <td style="text-align: center;" onclick="event.stopPropagation();">
                        <button class="btn btn-secondary btn-xs" onclick="AlertManagementPage.openDrawer('${alert.alert_id}')" title="Inspect details">
                            View
                        </button>
                    </td>
                </tr>
            `;
        }).join('');
    },

    /**
     * Render Alert Status Badge with Stage B Color Palette
     */
    renderStatusBadge(status) {
        const s = (status || 'NEW').toUpperCase();
        if (s === 'NEW') {
            return `<span class="badge" style="background: rgba(56, 189, 248, 0.15); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.3);">NEW</span>`;
        } else if (s === 'ACKNOWLEDGED') {
            return `<span class="badge" style="background: rgba(96, 165, 250, 0.15); color: #60a5fa; border: 1px solid rgba(96, 165, 250, 0.3);">ACKNOWLEDGED</span>`;
        } else if (s === 'INVESTIGATING') {
            return `<span class="badge badge-warning">INVESTIGATING</span>`;
        } else if (s === 'RESOLVED') {
            return `<span class="badge badge-normal">RESOLVED</span>`;
        } else if (s === 'DISMISSED') {
            return `<span class="badge badge-idle">DISMISSED</span>`;
        }
        return `<span class="badge badge-info">${s}</span>`;
    },

    /**
     * Update Pagination UI indicators
     */
    updatePaginationUI() {
        const start = this.totalItems === 0 ? 0 : (this.page - 1) * this.pageSize + 1;
        const end = Math.min(this.page * this.pageSize, this.totalItems);

        const elStart = document.getElementById('alert-page-start');
        if (elStart) elStart.textContent = UI.formatNumber(start);

        const elEnd = document.getElementById('alert-page-end');
        if (elEnd) elEnd.textContent = UI.formatNumber(end);

        const elTotal = document.getElementById('alert-page-total');
        if (elTotal) elTotal.textContent = UI.formatNumber(this.totalItems);

        const elCurrent = document.getElementById('alert-page-current');
        if (elCurrent) elCurrent.textContent = `Page ${this.page} of ${Math.max(1, this.totalPages)}`;

        const btnPrev = document.getElementById('alert-btn-prev');
        if (btnPrev) btnPrev.disabled = (this.page <= 1);

        const btnNext = document.getElementById('alert-btn-next');
        if (btnNext) btnNext.disabled = (this.page >= this.totalPages);
    },

    /**
     * Open Detail Drawer for Alert ID
     */
    async openDrawer(alertId) {
        this.selectedAlertId = alertId;
        const drawer = document.getElementById('alert-detail-drawer');
        if (!drawer) return;

        drawer.style.display = 'block';
        // Force reflow for smooth transition
        void drawer.offsetWidth;
        drawer.classList.add('active');

        // Default to overview tab
        this.switchDrawerTab('overview');

        // Load Alert Details
        await this.loadAlertDetails(alertId);
    },

    /**
     * Close Detail Drawer
     */
    closeDrawer() {
        const drawer = document.getElementById('alert-detail-drawer');
        if (!drawer) return;

        drawer.classList.remove('active');
        setTimeout(() => {
            drawer.style.display = 'none';
            this.selectedAlertId = null;
            this.activeAlert = null;
        }, 260);
    },

    /**
     * Load Alert Details and Populate Drawer Tabs
     */
    async loadAlertDetails(alertId) {
        try {
            const res = await window.api.get(`/api/alerts/${alertId}`);
            if (!res || !res.success || !res.data) {
                throw new Error(res.error || 'Failed to retrieve alert details');
            }

            const alert = res.data;
            this.activeAlert = alert;

            // Populate Header
            const elId = document.getElementById('alert-drawer-id');
            if (elId) elId.textContent = alert.alert_id;

            const elEventId = document.getElementById('alert-drawer-event-id');
            if (elEventId) elEventId.textContent = alert.event_id || '--';

            const elSevBadge = document.getElementById('alert-drawer-severity-badge');
            if (elSevBadge) {
                const sev = (alert.severity || 'INFO').toUpperCase();
                elSevBadge.textContent = sev;
                let sevCls = 'badge-info';
                if (sev === 'CRITICAL') sevCls = 'badge-critical';
                else if (sev === 'HIGH') sevCls = 'badge-high';
                else if (sev === 'MEDIUM') sevCls = 'badge-medium';
                else if (sev === 'LOW') sevCls = 'badge-low';
                elSevBadge.className = `badge ${sevCls}`;
            }

            const elStatBadge = document.getElementById('alert-drawer-status-badge');
            if (elStatBadge) {
                elStatBadge.innerHTML = this.renderStatusBadge(alert.status);
            }

            // Populate Tab 1: Overview & Evidence
            const elScore = document.getElementById('alert-detail-score');
            if (elScore) elScore.textContent = typeof alert.anomaly_score === 'number' ? alert.anomaly_score.toFixed(4) : '--';

            const elThresh = document.getElementById('alert-detail-threshold');
            if (elThresh) {
                const svt = alert.score_vs_threshold || {};
                const threshVal = typeof svt.threshold === 'number' ? svt.threshold : (typeof alert.threshold === 'number' ? alert.threshold : -0.089914);
                const isExceeds = svt.exceeds !== undefined ? svt.exceeds : (typeof alert.anomaly_score === 'number' && alert.anomaly_score >= threshVal);
                const statusStr = isExceeds ? ' (ANOMALOUS)' : ' (NOMINAL)';
                elThresh.textContent = `${threshVal.toFixed(6)}${statusStr}`;
            }

            const elConf = document.getElementById('alert-detail-confidence');
            if (elConf) elConf.textContent = 'N/A';

            const elDetector = document.getElementById('alert-detail-detector');
            if (elDetector) elDetector.textContent = alert.detector_name || alert.detector_version || 'Level A Isolation Forest';

            const elExpl = document.getElementById('alert-detail-explanation');
            if (elExpl) elExpl.textContent = alert.explanation || alert.severity_reason || alert.forensic_reason || 'Multi-factor policy corroborated attack event.';

            const elTrans = document.getElementById('alert-detail-transmitter');
            if (elTrans) elTrans.textContent = alert.transmitter || '--';

            const elProto = document.getElementById('alert-detail-protocol');
            if (elProto) elProto.textContent = alert.protocol || '--';

            const elSrcIp = document.getElementById('alert-detail-src-ip');
            if (elSrcIp) elSrcIp.textContent = alert.src_ip || '--';

            const elDstIp = document.getElementById('alert-detail-dst-ip');
            if (elDstIp) {
                const dst = alert.dst_ip || '--';
                const port = alert.dst_port ? `:${alert.dst_port}` : '';
                elDstIp.textContent = `${dst}${port}`;
            }

            const elSource = document.getElementById('alert-detail-source');
            if (elSource) {
                const prov = this.getProvenanceInfo(alert);
                elSource.innerHTML = `<span class="badge ${prov.badgeClass}" title="${this.escapeHtml(prov.title)}">${this.escapeHtml(prov.label)}</span>`;
            }

            const elTs = document.getElementById('alert-detail-timestamp');
            if (elTs) elTs.textContent = UI.formatDateTime(alert.created_at);

            const elEvidence = document.getElementById('alert-detail-evidence-json');
            if (elEvidence) {
                elEvidence.textContent = JSON.stringify(alert.evidence || {}, null, 2);
            }

            // Populate Tab 2: Lifecycle
            this.renderLifecycleControls(alert);

            // Populate Tab 3: Ownership
            const elAssigneeText = document.getElementById('alert-drawer-assignee-text');
            if (elAssigneeText) {
                elAssigneeText.textContent = alert.assigned_to || 'UNASSIGNED';
                elAssigneeText.style.color = alert.assigned_to ? 'var(--text-bright)' : 'var(--text-muted)';
            }
            const elAssignSelect = document.getElementById('alert-assign-select');
            if (elAssignSelect) {
                elAssignSelect.value = alert.assigned_to || '';
            }
            const elAssignNotes = document.getElementById('alert-assign-notes');
            if (elAssignNotes) elAssignNotes.value = '';

            // Populate Tab 4: Severity Override
            const elSevSelect = document.getElementById('alert-override-select');
            if (elSevSelect) elSevSelect.value = alert.severity;
            const elSevReason = document.getElementById('alert-override-reason');
            if (elSevReason) elSevReason.value = '';

            // Update Notes Count Badge on Tab
            const elNotesCount = document.getElementById('alert-drawer-notes-count');
            if (elNotesCount) elNotesCount.textContent = alert.notes_count || 0;

            // Populate Tab 7: Escalation
            this.renderEscalationTab(alert);

        } catch (err) {
            console.error('[AlertManagement] Failed to load alert details:', err);
            UI.showToast(`Error loading alert: ${err.message}`, 'error');
        }
    },

    /**
     * Render Deterministic State Machine Lifecycle Transition Controls
     */
    renderLifecycleControls(alert) {
        const container = document.getElementById('alert-lifecycle-buttons');
        const closedInfo = document.getElementById('alert-closed-info');
        const errEl = document.getElementById('alert-lifecycle-error');

        if (!container) return;
        if (errEl) errEl.style.display = 'none';

        const status = alert.status;
        let buttonsHtml = '';

        // State Machine Permitted Transitions:
        // NEW -> ACKNOWLEDGED, INVESTIGATING, DISMISSED
        // ACKNOWLEDGED -> INVESTIGATING, RESOLVED, DISMISSED
        // INVESTIGATING -> ACKNOWLEDGED, RESOLVED, DISMISSED
        // RESOLVED -> INVESTIGATING
        // DISMISSED -> INVESTIGATING

        if (status === 'NEW') {
            buttonsHtml += `
                <button class="btn btn-info btn-sm" onclick="AlertManagementPage.executeStatusTransition('ACKNOWLEDGED')">
                    👁️ Acknowledge Alert
                </button>
                <button class="btn btn-warning btn-sm" onclick="AlertManagementPage.executeStatusTransition('INVESTIGATING')">
                    🔍 Start Investigation
                </button>
                <button class="btn btn-secondary btn-sm" onclick="AlertManagementPage.promptCloseTransition('DISMISSED')">
                    🚫 Dismiss Alert
                </button>
            `;
        } else if (status === 'ACKNOWLEDGED') {
            buttonsHtml += `
                <button class="btn btn-warning btn-sm" onclick="AlertManagementPage.executeStatusTransition('INVESTIGATING')">
                    🔍 Start Investigation
                </button>
                <button class="btn btn-success btn-sm" onclick="AlertManagementPage.promptCloseTransition('RESOLVED')">
                    ✅ Mark Resolved
                </button>
                <button class="btn btn-secondary btn-sm" onclick="AlertManagementPage.promptCloseTransition('DISMISSED')">
                    🚫 Dismiss Alert
                </button>
            `;
        } else if (status === 'INVESTIGATING') {
            buttonsHtml += `
                <button class="btn btn-info btn-sm" onclick="AlertManagementPage.executeStatusTransition('ACKNOWLEDGED')">
                    ↩️ Step Down to Acknowledged
                </button>
                <button class="btn btn-success btn-sm" onclick="AlertManagementPage.promptCloseTransition('RESOLVED')">
                    ✅ Mark Resolved
                </button>
                <button class="btn btn-secondary btn-sm" onclick="AlertManagementPage.promptCloseTransition('DISMISSED')">
                    🚫 Dismiss Alert
                </button>
            `;
        } else if (status === 'RESOLVED' || status === 'DISMISSED') {
            buttonsHtml += `
                <button class="btn btn-warning btn-sm" onclick="AlertManagementPage.executeStatusTransition('INVESTIGATING')">
                    🔄 Reopen for Investigation
                </button>
            `;
        }

        container.innerHTML = buttonsHtml;

        // Render Closed Outcome Info
        if (closedInfo) {
            if (status === 'RESOLVED' || status === 'DISMISSED') {
                closedInfo.style.display = 'block';
                const textEl = document.getElementById('alert-closed-text');
                const metaEl = document.getElementById('alert-closed-meta');
                if (textEl) textEl.textContent = alert.resolution_notes || alert.dismissal_reason || 'No closure rationale specified.';
                if (metaEl) {
                    const resolvedAt = alert.resolved_at ? UI.formatDateTime(alert.resolved_at) : 'N/A';
                    metaEl.textContent = `Status: ${status} | Closed At: ${resolvedAt}`;
                }
            } else {
                closedInfo.style.display = 'none';
            }
        }
    },

    /**
     * Execute Lifecycle Status Transition
     */
    async executeStatusTransition(newStatus, reason = '') {
        if (!this.selectedAlertId) return;

        try {
            const payload = {
                status: newStatus,
                new_status: newStatus,
                reason: reason,
                changed_by: 'SOC Analyst',
                analyst: 'SOC Analyst'
            };

            const res = await window.api.post(`/api/alerts/${this.selectedAlertId}/status`, payload);
            if (res && res.success) {
                UI.showToast(`Alert transitioned to ${newStatus}`, 'success');
                await this.loadAlertDetails(this.selectedAlertId);
                this.loadQueue(false);
                this.loadOverview();
            } else {
                throw new Error(res.error || 'Transition rejected by state machine.');
            }
        } catch (err) {
            console.error('[AlertManagement] Status transition error:', err);
            const errEl = document.getElementById('alert-lifecycle-error');
            if (errEl) {
                errEl.style.display = 'block';
                errEl.textContent = err.message || 'Transition rejected.';
            }
            UI.showToast(`Status change failed: ${err.message}`, 'error');
        }
    },

    /**
     * Prompt Mandatory Rationale Modal for Closure Transitions (RESOLVED or DISMISSED)
     */
    promptCloseTransition(targetStatus) {
        const isResolved = targetStatus === 'RESOLVED';
        const title = isResolved ? 'Resolve Alert' : 'Dismiss Alert';
        const label = isResolved ? 'Resolution Summary & Remediation Notes:' : 'Dismissal Justification / False Positive Rationale:';

        const modalHtml = `
            <div style="font-size: 13px; color: var(--text-secondary); margin-bottom: 12px;">
                Mandatory operational audit requirement: Document the rationale for transitioning this alert to <strong>${targetStatus}</strong>.
            </div>
            <div style="margin-bottom: 12px;">
                <label style="display: block; font-size: 11px; font-weight: 600; color: var(--text-muted); margin-bottom: 4px;">${label}</label>
                <textarea id="modal-close-reason" class="form-control" rows="3" placeholder="Enter mandatory rationale..." style="font-size: 12px;"></textarea>
            </div>
        `;

        UI.showModal(title, modalHtml, () => {
            const reasonInput = document.getElementById('modal-close-reason');
            const reasonVal = reasonInput ? reasonInput.value.trim() : '';

            if (!reasonVal) {
                UI.showToast('Transition aborted: Non-empty rationale is required.', 'error');
                return;
            }

            this.executeStatusTransition(targetStatus, reasonVal);
        }, `Confirm ${targetStatus}`);
    },

    /**
     * Handle Assign Button Click
     */
    async handleAssignClick() {
        if (!this.selectedAlertId) return;

        const select = document.getElementById('alert-assign-select');
        const notesInput = document.getElementById('alert-assign-notes');
        const assignee = select ? select.value : '';
        const notes = notesInput ? notesInput.value.trim() : '';

        if (!assignee) {
            UI.showToast('Please select an analyst from the display roster.', 'warning');
            return;
        }

        try {
            const res = await window.api.post(`/api/alerts/${this.selectedAlertId}/assign`, {
                assigned_to: assignee,
                reason: notes || 'Assigned via SOC Alert Queue',
                analyst: 'SOC Lead'
            });

            if (res && res.success) {
                UI.showToast(`Alert assigned to ${assignee}`, 'success');
                await this.loadAlertDetails(this.selectedAlertId);
                this.loadQueue(false);
                this.loadOverview();
            } else {
                throw new Error(res.error || 'Assignment failed.');
            }
        } catch (err) {
            console.error('[AlertManagement] Assignment error:', err);
            UI.showToast(`Assignment failed: ${err.message}`, 'error');
        }
    },

    /**
     * Handle Unassign Button Click
     */
    async handleUnassignClick() {
        if (!this.selectedAlertId) return;

        try {
            const res = await window.api.post(`/api/alerts/${this.selectedAlertId}/assign`, {
                assigned_to: null,
                reason: 'Unassigned by operator',
                analyst: 'SOC Lead'
            });

            if (res && res.success) {
                UI.showToast('Alert unassigned.', 'info');
                await this.loadAlertDetails(this.selectedAlertId);
                this.loadQueue(false);
                this.loadOverview();
            } else {
                throw new Error(res.error || 'Unassignment failed.');
            }
        } catch (err) {
            console.error('[AlertManagement] Unassign error:', err);
            UI.showToast(`Unassign failed: ${err.message}`, 'error');
        }
    },

    /**
     * Handle Manual Severity Override Click
     */
    async handleSeverityOverrideClick() {
        if (!this.selectedAlertId) return;

        const select = document.getElementById('alert-override-select');
        const reasonInput = document.getElementById('alert-override-reason');

        const newSev = select ? select.value : '';
        const reason = reasonInput ? reasonInput.value.trim() : '';

        if (!reason) {
            UI.showToast('Severity override requires a mandatory, non-empty audit rationale.', 'error');
            return;
        }

        try {
            const res = await window.api.post(`/api/alerts/${this.selectedAlertId}/severity`, {
                severity: newSev,
                new_severity: newSev,
                reason: reason,
                changed_by: 'SOC Analyst',
                analyst: 'SOC Analyst'
            });

            if (res && res.success) {
                UI.showToast(`Severity overridden to ${newSev}`, 'success');
                if (reasonInput) reasonInput.value = '';
                await this.loadAlertDetails(this.selectedAlertId);
                this.loadQueue(false);
                this.loadOverview();
            } else {
                throw new Error(res.error || 'Severity override rejected.');
            }
        } catch (err) {
            console.error('[AlertManagement] Severity override error:', err);
            UI.showToast(`Severity override failed: ${err.message}`, 'error');
        }
    },

    /**
     * Load Versioned Work Notes for Alert
     */
    async loadAlertNotes(alertId) {
        const container = document.getElementById('alert-notes-list');
        if (!container) return;

        container.innerHTML = '<div style="color: var(--text-muted); font-size: 12px; text-align: center; padding: 20px;">Loading notes...</div>';

        try {
            const res = await window.api.get(`/api/alerts/${alertId}/notes`);
            if (res && res.success && res.data) {
                const notes = res.data;

                // Update count badge
                const elCount = document.getElementById('alert-drawer-notes-count');
                if (elCount) elCount.textContent = notes.length;

                if (notes.length === 0) {
                    container.innerHTML = `
                        <div style="text-align: center; padding: 24px 10px; color: var(--text-muted); font-size: 12px; background: rgba(15, 23, 42, 0.4); border-radius: 6px; border: 1px dashed var(--border-color);">
                            No notes recorded for this alert yet. Add the first triage observation above.
                        </div>
                    `;
                    return;
                }

                container.innerHTML = notes.map(n => {
                    const pinnedBadge = n.is_pinned 
                        ? `<span class="badge badge-warning" style="font-size: 10px;">📌 PINNED</span>` 
                        : '';
                    const versionBadge = `<span class="badge badge-info" style="font-size: 10px;">v${n.version}</span>`;
                    const editedAt = n.updated_at ? UI.formatDateTime(n.updated_at) : UI.formatDateTime(n.created_at);
                    const authorName = n.author || n.author_analyst || 'Analyst';
                    const noteText = n.content || n.note_text || '';

                    return `
                        <div class="card" style="border-left: 3px solid ${n.is_pinned ? '#f59e0b' : 'var(--border-color)'};">
                            <div class="card-body" style="padding: 12px 14px;">
                                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; flex-wrap: wrap; gap: 6px;">
                                    <div style="display: flex; align-items: center; gap: 6px;">
                                        ${pinnedBadge}
                                        ${versionBadge}
                                        <strong style="font-size: 12px; color: var(--text-bright);">${this.escapeHtml(authorName)}</strong>
                                    </div>
                                    <div style="font-size: 11px; color: var(--text-muted); font-family: var(--font-mono);">
                                        ${editedAt}
                                    </div>
                                </div>
                                <div style="font-size: 12px; color: var(--text-secondary); white-space: pre-wrap; margin-bottom: 8px;">${this.escapeHtml(noteText)}</div>
                                <div style="display: flex; justify-content: flex-end; gap: 6px;">
                                    <button class="btn btn-secondary btn-xs" onclick="AlertManagementPage.openNoteVersionsModal('${n.note_id}')">
                                        📜 View Revisions (${n.version})
                                    </button>
                                    <button class="btn btn-secondary btn-xs" onclick="AlertManagementPage.promptEditNote('${n.note_id}', '${this.escapeForAttribute(noteText)}', ${n.is_pinned ? 'true' : 'false'})">
                                        ✏️ Edit Note
                                    </button>
                                </div>
                            </div>
                        </div>
                    `;
                }).join('');
            }
        } catch (err) {
            console.error('[AlertManagement] Failed to load notes:', err);
            container.innerHTML = `<div style="color: #f87171; font-size: 12px;">Failed to load notes: ${err.message}</div>`;
        }
    },

    /**
     * Handle Save New Note Click
     */
    async handleSaveNoteClick() {
        if (!this.selectedAlertId) return;

        const textInput = document.getElementById('alert-new-note-content');
        const pinCheck = document.getElementById('alert-new-note-pinned');

        const noteText = textInput ? textInput.value.trim() : '';
        const isPinned = pinCheck ? pinCheck.checked : false;

        if (!noteText) {
            UI.showToast('Please enter note text.', 'warning');
            return;
        }

        try {
            const res = await window.api.post(`/api/alerts/${this.selectedAlertId}/notes`, {
                content: noteText,
                note_text: noteText,
                is_pinned: isPinned,
                author: 'SOC Analyst',
                analyst: 'SOC Analyst'
            });

            if (res && res.success) {
                UI.showToast('Note recorded successfully.', 'success');
                if (textInput) textInput.value = '';
                if (pinCheck) pinCheck.checked = false;
                await this.loadAlertNotes(this.selectedAlertId);
                this.loadQueue(false);
            } else {
                throw new Error(res.error || 'Failed to record note.');
            }
        } catch (err) {
            console.error('[AlertManagement] Note creation error:', err);
            UI.showToast(`Note creation failed: ${err.message}`, 'error');
        }
    },

    /**
     * Prompt Edit Note Modal (Enforces Immutability by Creating New Version)
     */
    promptEditNote(noteId, currentText, isPinned) {
        const modalHtml = `
            <div style="font-size: 13px; color: var(--text-secondary); margin-bottom: 12px;">
                Editing creates a new immutable version snapshot in the audit ledger. Previous versions are strictly preserved.
            </div>
            <div style="margin-bottom: 12px;">
                <label style="display: block; font-size: 11px; font-weight: 600; color: var(--text-muted); margin-bottom: 4px;">Updated Note Content:</label>
                <textarea id="modal-edit-note-content" class="form-control" rows="4" style="font-size: 12px;">${this.escapeHtml(currentText)}</textarea>
            </div>
            <div style="margin-bottom: 12px;">
                <label style="font-size: 12px; display: flex; align-items: center; gap: 6px; cursor: pointer;">
                    <input type="checkbox" id="modal-edit-note-pinned" ${isPinned ? 'checked' : ''}>
                    <span>Pin note to top</span>
                </label>
            </div>
        `;

        UI.showModal('Edit Work Note', modalHtml, async () => {
            const contentInput = document.getElementById('modal-edit-note-content');
            const pinnedInput = document.getElementById('modal-edit-note-pinned');

            const updatedContent = contentInput ? contentInput.value.trim() : '';
            const updatedPinned = pinnedInput ? pinnedInput.checked : false;

            if (!updatedContent) {
                UI.showToast('Note content cannot be empty.', 'error');
                return;
            }

            try {
                const res = await window.api.patch(`/api/alerts/notes/${noteId}`, {
                    content: updatedContent,
                    note_text: updatedContent,
                    new_content: updatedContent,
                    is_pinned: updatedPinned,
                    author: 'SOC Analyst',
                    analyst: 'SOC Analyst'
                });

                if (res && res.success) {
                    UI.showToast('Note updated (new version created).', 'success');
                    if (this.selectedAlertId) {
                        this.loadAlertNotes(this.selectedAlertId);
                    }
                } else {
                    throw new Error(res.error || 'Failed to update note.');
                }
            } catch (err) {
                console.error('[AlertManagement] Note update error:', err);
                UI.showToast(`Failed to edit note: ${err.message}`, 'error');
            }
        }, 'Save Revision');
    },

    /**
     * Open Note Version History Modal
     */
    async openNoteVersionsModal(noteId) {
        try {
            const res = await window.api.get(`/api/alerts/notes/${noteId}/versions`);
            if (res && res.success && res.data) {
                const versions = res.data;

                let bodyHtml = `
                    <div style="font-size: 12px; color: var(--text-muted); margin-bottom: 14px;">
                        Full immutable version history. Records cannot be altered or purged.
                    </div>
                    <div style="display: flex; flex-direction: column; gap: 12px;">
                `;

                versions.forEach(v => {
                    bodyHtml += `
                        <div style="padding: 10px 12px; background: rgba(15, 23, 42, 0.6); border: 1px solid var(--border-color); border-radius: 6px;">
                            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                                <div style="display: flex; align-items: center; gap: 6px;">
                                    <span class="badge badge-info" style="font-size: 10px;">Revision v${v.version}</span>
                                    <strong style="font-size: 11px; color: var(--text-bright);">${this.escapeHtml(v.edited_by || 'Analyst')}</strong>
                                </div>
                                <div style="font-size: 11px; color: var(--text-muted); font-family: var(--font-mono);">${UI.formatDateTime(v.created_at)}</div>
                            </div>
                            <div style="font-size: 12px; color: var(--text-secondary); white-space: pre-wrap;">${this.escapeHtml(v.content)}</div>
                        </div>
                    `;
                });

                bodyHtml += '</div>';

                UI.showModal(`Note Revision History (${versions.length} versions)`, bodyHtml, null, 'Close');
            }
        } catch (err) {
            console.error('[AlertManagement] Note versions error:', err);
            UI.showToast(`Failed to load note history: ${err.message}`, 'error');
        }
    },

    /**
     * Load Unified Append-Only Audit History for Alert
     */
    async loadAlertHistory(alertId) {
        const container = document.getElementById('alert-audit-timeline');
        if (!container) return;

        container.innerHTML = '<div style="color: var(--text-muted); font-size: 12px;">Loading audit trail...</div>';

        try {
            const res = await window.api.get(`/api/alerts/${alertId}/history`);
            if (res && res.success && res.data) {
                const entries = res.data;

                if (entries.length === 0) {
                    container.innerHTML = '<div style="color: var(--text-muted); font-size: 12px;">No historical changes recorded for this alert.</div>';
                    return;
                }

                container.innerHTML = entries.map(item => {
                    let typeClass = 'status-change';
                    let typeLabel = 'Status Transition';
                    let detail = '';

                    const entryType = item.history_type || item.type;
                    const fromVal = item.from !== undefined ? item.from : item.previous_value;
                    const toVal = item.to !== undefined ? item.to : item.new_value;
                    const author = item.changed_by || item.author || item.analyst || 'System';
                    const ts = item.changed_at || item.timestamp || item.created_at;

                    if (entryType === 'STATUS_CHANGE') {
                        typeClass = 'status-change';
                        typeLabel = 'Status Changed';
                        detail = `Changed from <strong>${fromVal || 'None'}</strong> &rarr; <strong>${toVal}</strong>.`;
                    } else if (entryType === 'SEVERITY_OVERRIDE') {
                        typeClass = 'severity-change';
                        typeLabel = 'Severity Override';
                        detail = `Overridden from <strong>${fromVal || 'None'}</strong> &rarr; <strong>${toVal}</strong>.`;
                    } else if (entryType === 'ASSIGNMENT_CHANGE') {
                        typeClass = 'assignment-change';
                        typeLabel = 'Analyst Assignment';
                        detail = `Assignment changed from <strong>${fromVal || 'None'}</strong> &rarr; <strong>${toVal || 'UNASSIGNED'}</strong>.`;
                    } else if (entryType === 'NOTE_ADDED' || entryType === 'NOTE_EDITED') {
                        typeClass = 'note-entry';
                        typeLabel = entryType === 'NOTE_ADDED' ? 'Note Created' : 'Note Revised';
                        detail = `Work note updated.`;
                    }

                    if (item.reason) {
                        detail += ` <div style="font-size: 11px; color: var(--text-muted); margin-top: 4px; font-style: italic;">Reason: "${this.escapeHtml(item.reason)}"</div>`;
                    }

                    return `
                        <div class="timeline-item ${typeClass}">
                            <div class="timeline-header">
                                <div class="timeline-title">${typeLabel} by <span style="color: var(--accent-cyan);">${this.escapeHtml(author)}</span></div>
                                <div class="timeline-time">${UI.formatDateTime(ts)}</div>
                            </div>
                            <div class="timeline-detail">${detail}</div>
                        </div>
                    `;
                }).join('');
            }
        } catch (err) {
            console.error('[AlertManagement] Failed to load history:', err);
            container.innerHTML = `<div style="color: #f87171; font-size: 12px;">Failed to load audit history: ${err.message}</div>`;
        }
    },

    /**
     * Render Escalation Tab (Link to Existing Investigation or Creation Form)
     */
    renderEscalationTab(alert) {
        const linkedBox = document.getElementById('alert-escalation-linked');
        const formBox = document.getElementById('alert-escalation-form');
        const invIdText = document.getElementById('alert-linked-inv-id');

        if (alert.investigation_id) {
            if (linkedBox) linkedBox.style.display = 'block';
            if (formBox) formBox.style.display = 'none';
            if (invIdText) invIdText.textContent = alert.investigation_id;
        } else {
            if (linkedBox) linkedBox.style.display = 'none';
            if (formBox) formBox.style.display = 'block';

            const titleInput = document.getElementById('alert-esc-title');
            if (titleInput) {
                titleInput.value = `[Alert Escalation] ${alert.alert_id} — ${alert.severity}`;
            }

            const descInput = document.getElementById('alert-esc-desc');
            if (descInput) {
                descInput.value = `Automated escalation from Operational Alert Queue.\nEvent ID: ${alert.event_id}\nSeverity: ${alert.severity}\nScore: ${alert.anomaly_score}\nVector: ${alert.severity_reason || 'ATTACK_ALERT'}`;
            }
        }
    },

    /**
     * Handle Escalation Button Click
     */
    async handleEscalateClick() {
        if (!this.selectedAlertId) return;

        const titleInput = document.getElementById('alert-esc-title');
        const descInput = document.getElementById('alert-esc-desc');

        const title = titleInput ? titleInput.value.trim() : '';
        const desc = descInput ? descInput.value.trim() : '';

        if (!title) {
            UI.showToast('Investigation title is required.', 'warning');
            return;
        }

        try {
            const res = await window.api.post(`/api/alerts/${this.selectedAlertId}/investigate`, {
                title: title,
                description: desc,
                lead_analyst: 'SOC Analyst'
            });

            if (res && res.success && res.data) {
                const invId = res.data.investigation_id;
                UI.showToast(`Alert escalated to investigation: ${invId}`, 'success');
                await this.loadAlertDetails(this.selectedAlertId);
                this.loadQueue(false);
            } else {
                throw new Error(res.error || 'Escalation failed.');
            }
        } catch (err) {
            console.error('[AlertManagement] Escalation error:', err);
            UI.showToast(`Escalation failed: ${err.message}`, 'error');
        }
    },

    /**
     * Handle Operator Dev-Mode Backfill Click
     */
    handleBackfillClick() {
        const modalHtml = `
            <div style="font-size: 13px; color: var(--text-secondary); margin-bottom: 12px;">
                Dev-Mode Tool: Backfills eligible unsuppressed <code>ATTACK_ALERT</code> events from <code>investigation_events</code> into the operational <code>alert_management</code> table.
            </div>
            <div style="font-size: 12px; color: var(--text-muted); margin-bottom: 12px;">
                Note: <code>NORMAL</code>, <code>VICTIM_DEGRADED</code>, <code>UNCERTAIN</code>, and suppressed events are strictly excluded by policy.
            </div>
            <div style="margin-bottom: 12px;">
                <label style="display: block; font-size: 11px; font-weight: 600; color: var(--text-muted); margin-bottom: 4px;">Event Limit:</label>
                <input type="number" id="modal-backfill-limit" class="form-control" value="500" min="1" max="5000" style="font-size: 12px;">
            </div>
        `;

        UI.showModal('Backfill Eligible Alerts', modalHtml, async () => {
            const limitInput = document.getElementById('modal-backfill-limit');
            const limitVal = limitInput ? parseInt(limitInput.value, 10) || 500 : 500;

            try {
                const res = await window.api.post('/api/alerts/backfill', { limit: limitVal });
                if (res && res.success && res.data) {
                    const count = res.data.backfilled_count || 0;
                    const total = res.data.total_unsuppressed_attack_alerts || 0;
                    UI.showToast(`Backfilled ${count} eligible alerts (Total ATTACK_ALERT pool: ${total}).`, 'success');
                    this.loadOverview();
                    this.loadQueue();
                } else {
                    throw new Error(res.error || 'Backfill operation failed.');
                }
            } catch (err) {
                console.error('[AlertManagement] Backfill error:', err);
                UI.showToast(`Backfill failed: ${err.message}`, 'error');
            }
        }, 'Execute Backfill');
    },

    /**
     * Helper to escape HTML characters
     */
    escapeHtml(str) {
        if (!str) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    },

    /**
     * Helper to escape text for HTML attribute
     */
    escapeForAttribute(str) {
        if (!str) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;')
            .replace(/\n/g, '\\n')
            .replace(/\r/g, '');
    }
};

// Register with global SPA navigation
if (window.nav) {
    window.nav.registerPageModule('alert-management', AlertManagementPage);
}
