/**
 * Page Module: Dataset Laboratory
 * Handles uploading external CSV/PCAP datasets, feature schema validation (FeatureValidator),
 * provenance tracking, and model anomaly detection execution.
 */

const DatasetLaboratoryPage = {
    initialized: false,

    init() {
        if (this.initialized) return;
        this.initialized = true;

        const dropzone = document.getElementById('dataset-dropzone');
        const fileInput = document.getElementById('dataset-file-input');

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
                    this.uploadDataset(e.dataTransfer.files[0]);
                }
            });
            fileInput.addEventListener('change', () => {
                if (fileInput.files.length > 0) {
                    this.uploadDataset(fileInput.files[0]);
                }
            });
        }

        // Register SSE listeners
        if (window.api && window.api.on) {
            window.api.on('dataset.upload.completed', () => this.loadDatasets());
            window.api.on('dataset.evaluation.completed', () => this.loadDatasets());
        }
    },

    onPageActivated() {
        this.init();
        this.loadDatasets();
    },

    async loadDatasets() {
        const tbody = document.getElementById('datasets-list-tbody');
        if (!tbody) return;

        try {
            const res = await window.api.get('/api/datasets');
            const datasets = (res && res.data) || [];

            if (datasets.length === 0) {
                tbody.innerHTML = `<tr><td colspan="7" class="text-center" style="padding: 30px; color: var(--text-muted);">No datasets uploaded yet. Drop a CSV or PCAP above to begin.</td></tr>`;
                return;
            }

            tbody.innerHTML = datasets.map(ds => `
                <tr>
                    <td><strong>${ds.name}</strong><br><small style="color: var(--text-muted);">${ds.original_filename}</small></td>
                    <td><span class="badge badge-info">${ds.file_type}</span></td>
                    <td>${UI.formatBytes(ds.file_size_bytes)}</td>
                    <td>${UI.formatNumber(ds.row_or_packet_count)}</td>
                    <td>${ds.is_compatible ? '<span class="badge badge-normal">COMPATIBLE</span>' : '<span class="badge badge-critical">INCOMPATIBLE</span>'}</td>
                    <td>${ds.has_labels ? `<span class="badge badge-normal">LABELED (${Object.keys(ds.label_distribution || {}).length} classes)</span>` : '<span class="badge badge-idle">UNLABELED</span>'}</td>
                    <td>
                        <div style="display: flex; gap: 6px;">
                            <button class="btn btn-secondary btn-sm" onclick="DatasetLaboratoryPage.inspectDataset('${ds.dataset_id}')">Inspect</button>
                            <button class="btn btn-outline btn-sm" onclick="DatasetLaboratoryPage.validateDataset('${ds.dataset_id}')">Validate</button>
                            <button class="btn btn-primary btn-sm" onclick="DatasetLaboratoryPage.evaluateDataset('${ds.dataset_id}')" ${!ds.is_compatible ? 'disabled' : ''}>Evaluate</button>
                            <button class="btn btn-danger btn-sm" onclick="DatasetLaboratoryPage.deleteDataset('${ds.dataset_id}')">Delete</button>
                        </div>
                    </td>
                </tr>
            `).join('');
        } catch (e) {
            console.error('Error loading datasets:', e);
            tbody.innerHTML = `<tr><td colspan="7" style="color: var(--severity-critical); text-align: center;">Failed to load datasets: ${e.message}</td></tr>`;
        }
    },

    async uploadDataset(file) {
        const formData = new FormData();
        formData.append('file', file);
        formData.append('name', file.name.replace(/\.[^/.]+$/, ''));

        const progressEl = document.getElementById('dataset-upload-progress');
        if (progressEl) progressEl.style.display = 'block';

        try {
            const res = await window.api.postFormData('/api/datasets/upload', formData);
            if (res.success) {
                UI.showToast(`Dataset '${res.data.name}' uploaded successfully.`, 'success');
                this.loadDatasets();
            } else {
                UI.showToast(res.error || 'Dataset upload failed.', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        } finally {
            if (progressEl) progressEl.style.display = 'none';
        }
    },

    async inspectDataset(datasetId) {
        try {
            const res = await window.api.get(`/api/datasets/${datasetId}`);
            if (!res.success || !res.data) throw new Error('Dataset not found');

            const ds = res.data;
            const labelsHtml = ds.has_labels
                ? Object.entries(ds.label_distribution || {}).map(([lbl, cnt]) => `<li><code>${lbl}</code>: ${UI.formatNumber(cnt)} packets</li>`).join('')
                : '<li>No ground-truth labels present (Unlabeled dataset).</li>';

            const modalContent = `
                <div style="display: flex; flex-direction: column; gap: 12px; font-size: 13px;">
                    <div><strong>Dataset ID:</strong> <code>${ds.dataset_id}</code></div>
                    <div><strong>Filename:</strong> ${ds.original_filename}</div>
                    <div><strong>File Size:</strong> ${UI.formatBytes(ds.file_size_bytes)}</div>
                    <div><strong>Total Records / Frames:</strong> ${UI.formatNumber(ds.row_or_packet_count)}</div>
                    <div><strong>Schema Type:</strong> <span class="badge badge-info">${ds.schema_type}</span></div>
                    <div><strong>Encapsulation:</strong> ${ds.encapsulation_type || 'N/A'}</div>
                    <div><strong>SHA-256 Hash:</strong> <br><code style="font-size: 11px; word-break: break-all; color: var(--accent-cyan);">${ds.sha256_hash || 'N/A'}</code></div>
                    <div><strong>Compatibility:</strong> ${ds.is_compatible ? '<span class="badge badge-normal">PASS</span>' : '<span class="badge badge-critical">FAIL</span>'}</div>
                    <div><strong>Label Distribution:</strong>
                        <ul style="margin-left: 20px; margin-top: 6px;">${labelsHtml}</ul>
                    </div>
                </div>
            `;
            UI.showModal(`Dataset Inspection: ${ds.name}`, modalContent);
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    async validateDataset(datasetId) {
        try {
            UI.showToast('Running FeatureValidator suite...', 'info');
            const res = await window.api.post(`/api/datasets/${datasetId}/validate`);
            if (res.success && res.validation_report) {
                const rep = res.validation_report;
                const statusBadge = rep.is_valid
                    ? '<span class="badge badge-normal">PASSED ALL CHECKS</span>'
                    : '<span class="badge badge-critical">FAILED VALIDATION</span>';

                const missingHtml = rep.missing_columns && rep.missing_columns.length > 0
                    ? `<div style="color: var(--severity-critical);"><strong>Missing Features (${rep.missing_columns.length}):</strong> ${rep.missing_columns.join(', ')}</div>`
                    : '<div style="color: var(--status-normal);">Zero missing feature columns.</div>';

                const issuesHtml = rep.issues && rep.issues.length > 0
                    ? `<div style="margin-top: 10px; color: var(--severity-critical);"><strong>Issues:</strong><ul>${rep.issues.map(i => `<li>${i}</li>`).join('')}</ul></div>`
                    : '<div style="color: var(--status-normal); margin-top: 8px;">No numerical stability or leakage issues detected.</div>';

                const modalContent = `
                    <div style="display: flex; flex-direction: column; gap: 10px; font-size: 13px;">
                        <div><strong>Validation Decision:</strong> ${statusBadge}</div>
                        <div><strong>Supported Pipeline:</strong> <span class="badge badge-info">${rep.supported_pipeline}</span></div>
                        <div><strong>Rows Checked:</strong> ${UI.formatNumber(rep.total_rows_checked)}</div>
                        <div><strong>Feature Count:</strong> ${rep.actual_feature_count} actual / ${rep.expected_feature_count} expected</div>
                        ${missingHtml}
                        <div><strong>Missing (NaN) Values:</strong> ${rep.missing_values_count}</div>
                        <div><strong>Infinite (+/-inf) Values:</strong> ${rep.infinite_values_count}</div>
                        <div><strong>Non-Numeric Columns:</strong> ${rep.non_numeric_columns ? rep.non_numeric_columns.length : 0}</div>
                        <div><strong>Data Leakage Detected:</strong> ${rep.data_leakage_detected ? '<span class="badge badge-critical">YES</span>' : '<span class="badge badge-normal">NO (Clean)</span>'}</div>
                        ${issuesHtml}
                    </div>
                `;
                UI.showModal('Feature Matrix Validation Report', modalContent);
            } else {
                UI.showToast(res.error || 'Validation failed.', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    async evaluateDataset(datasetId) {
        try {
            UI.showToast('Executing model anomaly detection without retraining...', 'info');
            const res = await window.api.post(`/api/datasets/${datasetId}/evaluate`, { max_rows: 50000 });
            if (res.success && res.data) {
                const evalRec = res.data;
                UI.showToast(res.message, 'success');

                const metricsHtml = evalRec.has_ground_truth && evalRec.metrics
                    ? `
                        <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-top: 10px;">
                            <div class="metric-card" style="padding: 8px; background: var(--bg-surface-2); border-radius: 4px; text-align: center;">
                                <div style="font-size: 10px; color: var(--text-muted);">PRECISION</div>
                                <div style="font-size: 16px; font-weight: 700; color: var(--accent-cyan);">${(evalRec.metrics.precision * 100).toFixed(1)}%</div>
                            </div>
                            <div class="metric-card" style="padding: 8px; background: var(--bg-surface-2); border-radius: 4px; text-align: center;">
                                <div style="font-size: 10px; color: var(--text-muted);">RECALL</div>
                                <div style="font-size: 16px; font-weight: 700; color: var(--accent-cyan);">${(evalRec.metrics.recall * 100).toFixed(1)}%</div>
                            </div>
                            <div class="metric-card" style="padding: 8px; background: var(--bg-surface-2); border-radius: 4px; text-align: center;">
                                <div style="font-size: 10px; color: var(--text-muted);">F1-SCORE</div>
                                <div style="font-size: 16px; font-weight: 700; color: var(--accent-cyan);">${(evalRec.metrics.f1_score * 100).toFixed(1)}%</div>
                            </div>
                        </div>
                    `
                    : `
                        <div style="margin-top: 10px; padding: 10px; background: var(--bg-surface-2); border-radius: 4px;">
                            <strong>Unlabeled Score Distribution:</strong>
                            <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px; margin-top: 6px; font-size: 12px;">
                                <div>Mean: <code>${evalRec.score_stats ? evalRec.score_stats.mean_score : '--'}</code></div>
                                <div>Std: <code>${evalRec.score_stats ? evalRec.score_stats.std_score : '--'}</code></div>
                                <div>Min: <code>${evalRec.score_stats ? evalRec.score_stats.min_score : '--'}</code></div>
                                <div>Max: <code>${evalRec.score_stats ? evalRec.score_stats.max_score : '--'}</code></div>
                            </div>
                        </div>
                    `;

                const modalContent = `
                    <div style="display: flex; flex-direction: column; gap: 10px; font-size: 13px;">
                        <div><strong>Evaluation ID:</strong> <code>${evalRec.evaluation_id}</code></div>
                        <div><strong>Model:</strong> <code>${evalRec.model_name}</code> (Threshold: <code>${evalRec.threshold}</code>)</div>
                        <div><strong>Total Records Evaluated:</strong> ${UI.formatNumber(evalRec.total_records)}</div>
                        <div><strong>Anomalies Detected:</strong> <strong style="color: var(--severity-critical);">${UI.formatNumber(evalRec.anomaly_count)}</strong> (${evalRec.anomaly_pct}%)</div>
                        <div><strong>Ground Truth Mode:</strong> ${evalRec.has_ground_truth ? '<span class="badge badge-normal">LABELED BENCHMARK</span>' : '<span class="badge badge-idle">UNLABELED SCORE ANALYSIS</span>'}</div>
                        ${metricsHtml}
                    </div>
                `;
                UI.showModal('Evaluation Results', modalContent);
                this.loadDatasets();
            } else {
                UI.showToast(res.error || 'Evaluation failed.', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    },

    async deleteDataset(datasetId) {
        if (!confirm('Are you sure you want to delete this dataset and its evaluation benchmarks?')) return;
        try {
            const res = await window.api.delete(`/api/datasets/${datasetId}`);
            if (res.success) {
                UI.showToast('Dataset deleted.', 'info');
                this.loadDatasets();
            } else {
                UI.showToast(res.error || 'Failed to delete dataset.', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    }
};

window.nav.registerPageModule('dataset-laboratory', DatasetLaboratoryPage);
