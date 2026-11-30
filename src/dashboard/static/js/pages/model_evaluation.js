/**
 * Page Module: Unified Model Evaluation Centre & Performance Analytics (Phase 5.5)
 * Supports:
 *   - Overview Statistics
 *   - Labeled Evaluation (Precision, Recall, F1, FPR, Specificity, Balanced Acc, MCC)
 *   - Continuous Curves (ROC-AUC & PR-AUC with Operating Point Markers)
 *   - Confusion Matrix with Sample Verification
 *   - Granular Per-Attack Category Recall Breakdown
 *   - Dual-Level Contextual Arbitration Impact Analysis
 *   - Threshold & Score Distribution Analysis with Exploratory Sensitivity Sweep
 *   - Historical Runs Table & Side-by-Side Comparison Modal
 *   - JSON & CSV Exporting
 */

const ModelEvaluationPage = {
    initialized: false,
    currentEvaluationId: null,
    selectedComparisonIds: new Set(),
    rocChart: null,
    prChart: null,
    perAttackChart: null,

    init() {
        if (this.initialized) return;
        this.initialized = true;

        this.initCharts();
        this.bindEvents();
    },

    initCharts() {
        // 1. ROC Chart
        const rocCtx = document.getElementById('eval-roc-chart');
        if (rocCtx && typeof Chart !== 'undefined') {
            this.rocChart = new Chart(rocCtx, {
                type: 'line',
                data: {
                    datasets: [
                        {
                            label: 'ROC Curve',
                            data: [],
                            borderColor: '#00f2fe',
                            borderWidth: 2,
                            fill: false,
                            tension: 0.1,
                            pointRadius: 0
                        },
                        {
                            label: 'Operating Point',
                            data: [],
                            borderColor: '#ef4444',
                            backgroundColor: '#ef4444',
                            pointRadius: 6,
                            pointHoverRadius: 8,
                            showLine: false
                        },
                        {
                            label: 'Random Chance',
                            data: [{x: 0, y: 0}, {x: 1, y: 1}],
                            borderColor: '#64748b',
                            borderWidth: 1,
                            borderDash: [5, 5],
                            fill: false,
                            pointRadius: 0
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        x: {
                            type: 'linear',
                            min: 0,
                            max: 1,
                            title: { display: true, text: 'False Positive Rate (FPR)', color: '#94a3b8' },
                            grid: { color: 'rgba(255, 255, 255, 0.05)' }
                        },
                        y: {
                            type: 'linear',
                            min: 0,
                            max: 1,
                            title: { display: true, text: 'True Positive Rate (TPR)', color: '#94a3b8' },
                            grid: { color: 'rgba(255, 255, 255, 0.05)' }
                        }
                    },
                    plugins: {
                        legend: { display: true, labels: { color: '#94a3b8', boxWidth: 12 } }
                    }
                }
            });
        }

        // 2. PR Chart
        const prCtx = document.getElementById('eval-pr-chart');
        if (prCtx && typeof Chart !== 'undefined') {
            this.prChart = new Chart(prCtx, {
                type: 'line',
                data: {
                    datasets: [
                        {
                            label: 'PR Curve',
                            data: [],
                            borderColor: '#4facfe',
                            borderWidth: 2,
                            fill: false,
                            tension: 0.1,
                            pointRadius: 0
                        },
                        {
                            label: 'Operating Point',
                            data: [],
                            borderColor: '#f59e0b',
                            backgroundColor: '#f59e0b',
                            pointRadius: 6,
                            pointHoverRadius: 8,
                            showLine: false
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        x: {
                            type: 'linear',
                            min: 0,
                            max: 1,
                            title: { display: true, text: 'Recall', color: '#94a3b8' },
                            grid: { color: 'rgba(255, 255, 255, 0.05)' }
                        },
                        y: {
                            type: 'linear',
                            min: 0,
                            max: 1,
                            title: { display: true, text: 'Precision', color: '#94a3b8' },
                            grid: { color: 'rgba(255, 255, 255, 0.05)' }
                        }
                    },
                    plugins: {
                        legend: { display: true, labels: { color: '#94a3b8', boxWidth: 12 } }
                    }
                }
            });
        }

        // 3. Per-Attack Bar Chart
        if (typeof SOCCharts !== 'undefined') {
            this.perAttackChart = SOCCharts.createBarChart('eval-per-attack-chart', [], [], '#00f2fe');
        }
    },

    bindEvents() {
        const selectEl = document.getElementById('eval-runs-select');
        if (selectEl) {
            selectEl.addEventListener('change', () => {
                this.loadEvaluationDetails(selectEl.value);
            });
        }

        // Export JSON
        const btnJson = document.getElementById('btn-export-eval-json');
        if (btnJson) {
            btnJson.addEventListener('click', () => {
                if (this.currentEvaluationId) {
                    window.open(`/api/evaluations/${this.currentEvaluationId}/export?format=json`, '_blank');
                }
            });
        }

        // Export CSV
        const btnCsv = document.getElementById('btn-export-eval-csv');
        if (btnCsv) {
            btnCsv.addEventListener('click', () => {
                if (this.currentEvaluationId) {
                    window.open(`/api/evaluations/${this.currentEvaluationId}/export?format=csv`, '_blank');
                }
            });
        }

        // Compare Runs Button
        const btnCompare = document.getElementById('btn-compare-selected-evals');
        if (btnCompare) {
            btnCompare.addEventListener('click', () => {
                this.openComparisonModal();
            });
        }

        // Close Comparison Modal
        const btnCloseModal = document.getElementById('btn-close-comparison-modal');
        if (btnCloseModal) {
            btnCloseModal.addEventListener('click', () => {
                document.getElementById('eval-comparison-modal').style.display = 'none';
            });
        }
    },

    onPageActivated() {
        this.init();
        this.loadOverviewStats();
        this.loadEvaluationRuns();
    },

    async loadOverviewStats() {
        try {
            const res = await window.api.get('/api/evaluations/overview');
            if (res && res.success && res.data) {
                const d = res.data;
                document.getElementById('eval-overview-total').textContent = UI.formatNumber(d.total_evaluations);
                document.getElementById('eval-overview-completed').textContent = UI.formatNumber(d.completed_evaluations);
                document.getElementById('eval-overview-datasets').textContent = UI.formatNumber(d.unique_datasets_count);
            }
        } catch (e) {
            console.error('Error loading evaluation overview stats:', e);
        }
    },

    async loadEvaluationRuns() {
        const selectEl = document.getElementById('eval-runs-select');
        if (!selectEl) return;

        try {
            const res = await window.api.get('/api/evaluations');
            const evals = (res && res.data) || [];

            if (evals.length === 0) {
                selectEl.innerHTML = '<option value="">No evaluation benchmark runs recorded</option>';
                this.displayEmptyState();
                this.renderHistoryTable([]);
                return;
            }

            selectEl.innerHTML = evals.map(e => `
                <option value="${e.evaluation_id}">
                    [${e.pipeline_type || 'LEVEL_A'}] ${e.model_name} - ${UI.formatDateTime(e.evaluated_at)} - ${e.has_ground_truth ? 'LABELED' : 'UNLABELED'} (${UI.formatNumber(e.total_records)} recs)
                </option>
            `).join('');

            this.renderHistoryTable(evals);

            // Select the most recent run
            const targetId = this.currentEvaluationId && evals.some(e => e.evaluation_id === this.currentEvaluationId)
                ? this.currentEvaluationId
                : evals[0].evaluation_id;

            selectEl.value = targetId;
            this.loadEvaluationDetails(targetId);
        } catch (e) {
            console.error('Error loading evaluation runs:', e);
        }
    },

    async loadEvaluationDetails(evaluationId) {
        if (!evaluationId) {
            this.displayEmptyState();
            return;
        }

        this.currentEvaluationId = evaluationId;

        try {
            const res = await window.api.get(`/api/evaluations/${evaluationId}`);
            if (!res.success || !res.data) throw new Error('Evaluation run not found');

            const ev = res.data;
            this.renderEvaluationReport(ev);
        } catch (e) {
            console.error('Error fetching evaluation details:', e);
            UI.showToast(e.message, 'error');
        }
    },

    displayEmptyState() {
        document.getElementById('eval-labeled-section').style.display = 'none';
        document.getElementById('eval-unlabeled-section').style.display = 'none';
        document.getElementById('eval-empty-state').style.display = 'block';
    },

    renderEvaluationReport(ev) {
        document.getElementById('eval-empty-state').style.display = 'none';

        // Summary metadata
        document.getElementById('eval-meta-model').textContent = `[${ev.pipeline_type || 'LEVEL_A'}] ${ev.model_name}`;
        document.getElementById('eval-meta-thresh').textContent = (ev.threshold !== undefined && ev.threshold !== null) ? Number(ev.threshold).toFixed(6) : '--';
        document.getElementById('eval-meta-records').textContent = UI.formatNumber(ev.total_records);
        document.getElementById('eval-meta-anomalies').textContent = `${UI.formatNumber(ev.anomaly_count)} (${ev.anomaly_pct.toFixed(2)}%)`;
        document.getElementById('eval-meta-model-hash').textContent = (ev.model_hash || 'N/A').substring(0, 16) + '...';
        document.getElementById('eval-meta-dataset-hash').textContent = (ev.dataset_hash || 'N/A').substring(0, 16) + '...';

        document.getElementById('eval-meta-mode').innerHTML = ev.has_ground_truth
            ? '<span class="badge badge-normal">GROUND TRUTH VALIDATED</span>'
            : '<span class="badge badge-idle">UNLABELED (Score Distribution Only)</span>';

        if (ev.has_ground_truth) {
            document.getElementById('eval-labeled-section').style.display = 'block';
            document.getElementById('eval-unlabeled-section').style.display = 'none';

            const m = ev.metrics || {};
            // Performance Cards
            document.getElementById('eval-metric-precision').textContent = m.precision !== null && m.precision !== undefined ? (m.precision * 100).toFixed(2) + '%' : 'N/A';
            document.getElementById('eval-metric-recall').textContent = m.recall !== null && m.recall !== undefined ? (m.recall * 100).toFixed(2) + '%' : 'N/A';
            document.getElementById('eval-metric-f1').textContent = m.f1_score !== null && m.f1_score !== undefined ? (m.f1_score * 100).toFixed(2) + '%' : 'N/A';
            document.getElementById('eval-metric-roc').textContent = m.roc_auc !== null && m.roc_auc !== undefined ? Number(m.roc_auc).toFixed(4) : 'N/A';
            document.getElementById('eval-metric-pr').textContent = m.pr_auc !== null && m.pr_auc !== undefined ? Number(m.pr_auc).toFixed(4) : 'N/A';
            document.getElementById('eval-metric-fpr').textContent = m.fpr !== null && m.fpr !== undefined ? (m.fpr * 100).toFixed(2) + '%' : 'N/A';
            document.getElementById('eval-metric-specificity').textContent = m.specificity !== null && m.specificity !== undefined ? (m.specificity * 100).toFixed(2) + '%' : 'N/A';
            document.getElementById('eval-metric-balanced-acc').textContent = m.balanced_accuracy !== null && m.balanced_accuracy !== undefined ? (m.balanced_accuracy * 100).toFixed(2) + '%' : 'N/A';
            document.getElementById('eval-metric-mcc').textContent = m.mcc !== null && m.mcc !== undefined ? Number(m.mcc).toFixed(4) : 'N/A';

            // Confusion Matrix
            const cm = ev.confusion_matrix || {};
            const tp = cm.true_positive || 0;
            const fn = cm.false_negative || 0;
            const fp = cm.false_positive || 0;
            const tn = cm.true_negative || 0;
            document.getElementById('cm-tp').textContent = UI.formatNumber(tp);
            document.getElementById('cm-fn').textContent = UI.formatNumber(fn);
            document.getElementById('cm-fp').textContent = UI.formatNumber(fp);
            document.getElementById('cm-tn').textContent = UI.formatNumber(tn);

            const cmSum = tp + fn + fp + tn;
            document.getElementById('cm-sample-verification').textContent =
                `Sample Count Check: ${tp} + ${fp} + ${tn} + ${fn} = ${cmSum} labeled records`;

            // Dual-Level Contextual Arbitration Card
            const arbCard = document.getElementById('eval-arbitration-card');
            const arbImpact = ev.arbitration_metrics || {};
            if (ev.pipeline_type === 'COMBINED_DUAL' && arbImpact && Object.keys(arbImpact).length > 0) {
                arbCard.style.display = 'block';
                document.getElementById('arb-fp-reduction').textContent = arbImpact.fp_delta !== null ? Math.abs(arbImpact.fp_delta) : '0';
                document.getElementById('arb-suppressed-count').textContent = UI.formatNumber(arbImpact.suppressed_detections_count || 0);
                document.getElementById('arb-precision-delta').textContent = arbImpact.precision_delta !== null ? (arbImpact.precision_delta >= 0 ? '+' : '') + (arbImpact.precision_delta * 100).toFixed(2) + '%' : 'N/A';
                document.getElementById('arb-fpr-delta').textContent = arbImpact.fpr_reduction !== null ? (arbImpact.fpr_reduction * 100).toFixed(2) + '%' : 'N/A';
                document.getElementById('arb-confirmed-count').textContent = UI.formatNumber(arbImpact.confirmed_alerts_count || 0);
            } else {
                arbCard.style.display = 'none';
            }

            // ROC & PR Curves
            this.updateCurveCharts(ev);

            // Per-attack breakdown
            this.renderPerAttackBreakdown(ev.per_attack_metrics || {});

            // Threshold analysis
            this.renderThresholdAnalysis(ev);

        } else {
            // Unlabeled evaluation view
            document.getElementById('eval-labeled-section').style.display = 'none';
            document.getElementById('eval-unlabeled-section').style.display = 'block';

            const s = ev.score_stats || {};
            document.getElementById('eval-unlabeled-mean').textContent = s.mean !== undefined ? Number(s.mean).toFixed(4) : (s.mean_score !== undefined ? Number(s.mean_score).toFixed(4) : 'N/A');
            document.getElementById('eval-unlabeled-std').textContent = s.std !== undefined ? Number(s.std).toFixed(4) : (s.std_score !== undefined ? Number(s.std_score).toFixed(4) : 'N/A');
            document.getElementById('eval-unlabeled-min').textContent = s.min !== undefined ? Number(s.min).toFixed(4) : (s.min_score !== undefined ? Number(s.min_score).toFixed(4) : 'N/A');
            document.getElementById('eval-unlabeled-max').textContent = s.max !== undefined ? Number(s.max).toFixed(4) : (s.max_score !== undefined ? Number(s.max_score).toFixed(4) : 'N/A');
            document.getElementById('eval-unlabeled-p50').textContent = s.median !== undefined ? Number(s.median).toFixed(4) : (s.p50 !== undefined ? Number(s.p50).toFixed(4) : 'N/A');
            document.getElementById('eval-unlabeled-p95').textContent = s.p95 !== undefined ? Number(s.p95).toFixed(4) : 'N/A';
            document.getElementById('eval-unlabeled-p99').textContent = s.p99 !== undefined ? Number(s.p99).toFixed(4) : 'N/A';
        }
    },

    updateCurveCharts(ev) {
        // ROC Curve
        const rocData = ev.roc_curve || {};
        const rocPts = (rocData.curve_points || []).map(p => ({ x: p.fpr, y: p.tpr }));
        const rocOp = rocData.operating_point ? [{ x: rocData.operating_point.fpr, y: rocData.operating_point.tpr }] : [];
        document.getElementById('roc-auc-badge').textContent = rocData.roc_auc !== null && rocData.roc_auc !== undefined ? `AUC: ${Number(rocData.roc_auc).toFixed(4)}` : 'AUC: N/A';

        if (this.rocChart) {
            this.rocChart.data.datasets[0].data = rocPts;
            this.rocChart.data.datasets[1].data = rocOp;
            this.rocChart.update();
        }

        // PR Curve
        const prData = ev.pr_curve || {};
        const prPts = (prData.curve_points || []).map(p => ({ x: p.recall, y: p.precision }));
        const prOp = prData.operating_point ? [{ x: prData.operating_point.recall, y: prData.operating_point.precision }] : [];
        document.getElementById('pr-auc-badge').textContent = prData.pr_auc !== null && prData.pr_auc !== undefined ? `AP: ${Number(prData.pr_auc).toFixed(4)}` : 'AP: N/A';

        if (this.prChart) {
            this.prChart.data.datasets[0].data = prPts;
            this.prChart.data.datasets[1].data = prOp;
            this.prChart.update();
        }
    },

    renderPerAttackBreakdown(attacks) {
        const attackTbody = document.getElementById('eval-per-attack-tbody');
        if (!attackTbody) return;

        const entries = Object.entries(attacks);
        if (entries.length === 0) {
            attackTbody.innerHTML = '<tr><td colspan="6" style="text-align: center; color: var(--text-muted);">No attack family breakdown recorded in this evaluation.</td></tr>';
            if (this.perAttackChart) SOCCharts.updateChart(this.perAttackChart, [], []);
            return;
        }

        const rows = entries.map(([att, m]) => {
            const recall = m.recall !== undefined ? m.recall : 0;
            const badgeClass = recall >= 0.8 ? 'badge-normal' : (recall >= 0.4 ? 'badge-medium' : 'badge-high');
            return `
                <tr>
                    <td><strong>${att}</strong></td>
                    <td>${UI.formatNumber(m.total_samples || m.total_packets || 0)}</td>
                    <td>${UI.formatNumber(m.detected_samples || m.detected_packets || 0)}</td>
                    <td>${UI.formatNumber(m.missed_samples || m.false_negative_count || 0)}</td>
                    <td><span class="badge ${badgeClass}">${(recall * 100).toFixed(1)}%</span></td>
                    <td><code>${Number(m.mean_score || m.mean_anomaly_score || 0).toFixed(4)}</code></td>
                </tr>
            `;
        });
        attackTbody.innerHTML = rows.join('');

        if (this.perAttackChart) {
            const labels = entries.map(([att]) => att);
            const recalls = entries.map(([, m]) => (m.recall !== undefined ? m.recall : 0) * 100);
            SOCCharts.updateChart(this.perAttackChart, labels, recalls);
        }
    },

    renderThresholdAnalysis(ev) {
        const ta = ev.threshold_analysis || {};
        const normDist = ta.normal_distribution || {};
        const atkDist = ta.attack_distribution || {};

        document.getElementById('thresh-deployed-val').textContent = Number(ev.threshold || -0.089914).toFixed(6);
        document.getElementById('thresh-normal-mean').textContent = normDist.mean !== undefined ? Number(normDist.mean).toFixed(4) : 'N/A';
        document.getElementById('thresh-attack-mean').textContent = atkDist.mean !== undefined ? Number(atkDist.mean).toFixed(4) : 'N/A';

        const tbody = document.getElementById('thresh-sensitivity-tbody');
        if (!tbody) return;

        const sweep = ta.sensitivity_sweep || [];
        if (sweep.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: var(--text-muted);">Sensitivity sweep data unavailable.</td></tr>';
            return;
        }

        const rows = sweep.map(s => {
            const isDep = s.is_deployed;
            const precStr = s.precision !== null && s.precision !== undefined ? (s.precision * 100).toFixed(2) + '%' : 'N/A';
            const recStr = s.recall !== null && s.recall !== undefined ? (s.recall * 100).toFixed(2) + '%' : 'N/A';
            const f1Str = s.f1_score !== null && s.f1_score !== undefined ? (s.f1_score * 100).toFixed(2) + '%' : 'N/A';
            return `
                <tr style="${isDep ? 'background: rgba(0, 242, 254, 0.08); font-weight: 600;' : ''}">
                    <td>P${s.percentile}</td>
                    <td><code>${Number(s.candidate_threshold).toFixed(6)}</code></td>
                    <td>${s.anomaly_rate_pct.toFixed(2)}%</td>
                    <td>${precStr}</td>
                    <td>${recStr}</td>
                    <td>${f1Str}</td>
                    <td>${isDep ? '<span class="badge badge-normal">DEPLOYED</span>' : '<span class="badge badge-idle">EXPLORATORY</span>'}</td>
                </tr>
            `;
        });
        tbody.innerHTML = rows.join('');
    },

    renderHistoryTable(evals) {
        const tbody = document.getElementById('eval-history-tbody');
        if (!tbody) return;

        if (evals.length === 0) {
            tbody.innerHTML = '<tr><td colspan="11" style="text-align: center; color: var(--text-muted);">No evaluation runs found.</td></tr>';
            return;
        }

        const rows = evals.map(e => {
            const m = e.metrics || {};
            const prec = m.precision !== null && m.precision !== undefined ? (m.precision * 100).toFixed(1) + '%' : 'N/A';
            const rec = m.recall !== null && m.recall !== undefined ? (m.recall * 100).toFixed(1) + '%' : 'N/A';
            const f1 = m.f1_score !== null && m.f1_score !== undefined ? (m.f1_score * 100).toFixed(1) + '%' : 'N/A';
            const isChecked = this.selectedComparisonIds.has(e.evaluation_id) ? 'checked' : '';

            return `
                <tr>
                    <td><input type="checkbox" class="eval-compare-cb" data-id="${e.evaluation_id}" ${isChecked}></td>
                    <td><code style="font-size: 11px;">${e.evaluation_id}</code></td>
                    <td><span class="badge badge-info">${e.pipeline_type || 'LEVEL_A'}</span></td>
                    <td><strong>${e.model_name}</strong></td>
                    <td>${(e.dataset_id || '').substring(0, 16)}</td>
                    <td>${UI.formatNumber(e.total_records)}</td>
                    <td>${prec}</td>
                    <td>${rec}</td>
                    <td>${f1}</td>
                    <td><small style="color: var(--text-muted);">${UI.formatDateTime(e.evaluated_at)}</small></td>
                    <td><button class="btn btn-secondary btn-sm" onclick="ModelEvaluationPage.loadEvaluationDetails('${e.evaluation_id}')">View</button></td>
                </tr>
            `;
        });
        tbody.innerHTML = rows.join('');

        // Attach checkbox change handlers
        document.querySelectorAll('.eval-compare-cb').forEach(cb => {
            cb.addEventListener('change', () => {
                const eid = cb.getAttribute('data-id');
                if (cb.checked) {
                    this.selectedComparisonIds.add(eid);
                } else {
                    this.selectedComparisonIds.delete(eid);
                }
                this.updateCompareButtonState();
            });
        });
    },

    updateCompareButtonState() {
        const btn = document.getElementById('btn-compare-selected-evals');
        if (!btn) return;

        const count = this.selectedComparisonIds.size;
        btn.textContent = `⚖️ Compare Selected Runs (${count})`;
        btn.disabled = count < 2;
    },

    async openComparisonModal() {
        const modal = document.getElementById('eval-comparison-modal');
        const modalBody = document.getElementById('eval-comparison-body');
        if (!modal || !modalBody) return;

        modal.style.display = 'flex';
        modalBody.innerHTML = '<div style="text-align: center; color: var(--text-muted); padding: 20px;">Computing side-by-side comparison...</div>';

        try {
            const res = await window.api.post('/api/evaluations/compare', {
                evaluation_ids: Array.from(this.selectedComparisonIds)
            });

            if (!res.success || !res.data) throw new Error(res.error || 'Comparison failed');

            const comp = res.data;
            this.renderComparisonContent(comp, modalBody);
        } catch (e) {
            console.error('Comparison error:', e);
            modalBody.innerHTML = `<div class="alert-box critical">${e.message}</div>`;
        }
    },

    renderComparisonContent(comp, container) {
        const evals = comp.evaluations || [];
        const warnings = comp.warnings || [];

        let warningsHtml = '';
        if (warnings.length > 0) {
            warningsHtml = `
                <div class="alert-box warning" style="margin-bottom: 16px;">
                    <strong>⚠️ Compatibility Disclosures:</strong>
                    <ul style="margin: 4px 0 0 16px; padding: 0;">
                        ${warnings.map(w => `<li>${w}</li>`).join('')}
                    </ul>
                </div>
            `;
        }

        const metricsToCompare = [
            { key: 'pipeline_type', label: 'Pipeline Type', fmt: v => v || 'LEVEL_A' },
            { key: 'model_name', label: 'Model Artifact', fmt: v => v || '--' },
            { key: 'threshold', label: 'Threshold', fmt: v => v !== undefined ? Number(v).toFixed(6) : '--' },
            { key: 'total_records', label: 'Total Records', fmt: v => UI.formatNumber(v) },
            { key: 'anomaly_pct', label: 'Anomaly Rate', fmt: v => v !== undefined ? Number(v).toFixed(2) + '%' : '--' },
            { key: 'precision', label: 'Precision', fmt: (v, m) => m && m.precision !== null ? (m.precision * 100).toFixed(2) + '%' : 'N/A' },
            { key: 'recall', label: 'Recall', fmt: (v, m) => m && m.recall !== null ? (m.recall * 100).toFixed(2) + '%' : 'N/A' },
            { key: 'f1_score', label: 'F1-Score', fmt: (v, m) => m && m.f1_score !== null ? (m.f1_score * 100).toFixed(2) + '%' : 'N/A' },
            { key: 'fpr', label: 'False Positive Rate', fmt: (v, m) => m && m.fpr !== null ? (m.fpr * 100).toFixed(2) + '%' : 'N/A' },
            { key: 'roc_auc', label: 'ROC-AUC', fmt: (v, m) => m && m.roc_auc !== null ? Number(m.roc_auc).toFixed(4) : 'N/A' },
            { key: 'pr_auc', label: 'PR-AUC (AP)', fmt: (v, m) => m && m.pr_auc !== null ? Number(m.pr_auc).toFixed(4) : 'N/A' }
        ];

        let tableHtml = `
            <div class="table-responsive">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Evaluation Run</th>
                            ${evals.map(e => `<th><code>${e.evaluation_id}</code></th>`).join('')}
                        </tr>
                    </thead>
                    <tbody>
                        ${metricsToCompare.map(row => `
                            <tr>
                                <td><strong>${row.label}</strong></td>
                                ${evals.map(e => `<td>${row.fmt(e[row.key], e.metrics)}</td>`).join('')}
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        `;

        container.innerHTML = warningsHtml + tableHtml;
    }
};

window.nav.registerPageModule('model-evaluation', ModelEvaluationPage);
