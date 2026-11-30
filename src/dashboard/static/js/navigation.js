/**
 * Single-Page Application (SPA) Router & Navigation Manager
 * Manages active page visibility, sidebar state, breadcrumbs, and page lifecycle.
 */

class NavigationManager {
    constructor() {
        this.currentPage = 'overview';
        this.pageTitles = {
            'overview': 'Security Overview Dashboard',
            'alert-management': 'Operational Alert Lifecycle & Triage Management',
            'live-monitoring': 'Live Host IP Network Monitoring',
            'pcap-analysis': 'Offline PCAP Replay & Packet Analysis',
            'dataset-laboratory': 'Dataset Laboratory (CSV & PCAP Ingestion)',
            'model-evaluation': 'Model Performance Benchmark & Drift Analysis',
            'anomaly-investigation': 'Security Anomaly & Alert Investigation',
            'traffic-analytics': 'Network Traffic & Flow Analytics',
            'reports': 'Historical Sessions & Forensic Reports',
            'system-health': 'System Health, Hardware & Pipeline Status',
            'settings': 'Cybersecurity Engine Settings'
        };

        this.pageModules = {};
        this._initEvents();
    }

    registerPageModule(pageId, moduleObj) {
        this.pageModules[pageId] = moduleObj;
    }

    _initEvents() {
        // Handle hash navigation
        window.addEventListener('hashchange', () => {
            const pageId = window.location.hash.replace('#/', '').replace('#', '') || 'overview';
            this.navigateTo(pageId, false);
        });

        // Sidebar collapse toggle
        const toggleBtn = document.getElementById('sidebar-toggle');
        if (toggleBtn) {
            toggleBtn.addEventListener('click', () => {
                const sidebar = document.getElementById('app-sidebar');
                if (sidebar) sidebar.classList.toggle('collapsed');
            });
        }
    }

    navigateTo(pageId, updateHash = true) {
        if (!this.pageTitles[pageId] || pageId === 'wifi-monitoring') {
            pageId = 'overview';
            if (window.location.hash !== '#/overview' && window.location.hash !== '') {
                window.location.hash = '#/overview';
            }
        }

        // Hide all page views
        document.querySelectorAll('.page-view').forEach(view => {
            view.classList.remove('active');
        });

        // Remove active class from nav items
        document.querySelectorAll('.nav-item').forEach(item => {
            item.classList.remove('active');
        });

        // Show target page view
        const targetView = document.getElementById(`page-${pageId}`);
        if (targetView) {
            targetView.classList.add('active');
        }

        // Mark active nav item
        const activeNav = document.querySelector(`.nav-item[data-page="${pageId}"]`);
        if (activeNav) {
            activeNav.classList.add('active');
        }

        // Update breadcrumb
        const titleEl = document.getElementById('page-title-text');
        const breadcrumbEl = document.getElementById('breadcrumb-page-name');
        if (titleEl) titleEl.textContent = this.pageTitles[pageId];
        if (breadcrumbEl) breadcrumbEl.textContent = this.pageTitles[pageId];

        this.currentPage = pageId;

        if (updateHash) {
            window.location.hash = `#/${pageId}`;
        }

        // Trigger page lifecycle hook
        const mod = this.pageModules[pageId];
        if (mod && typeof mod.onPageActivated === 'function') {
            try {
                mod.onPageActivated();
            } catch (e) {
                console.error(`Error activating page module '${pageId}':`, e);
            }
        }
    }

    init() {
        let initialPage = window.location.hash.replace('#/', '').replace('#', '') || 'overview';
        if (!this.pageTitles[initialPage] || initialPage === 'wifi-monitoring') {
            initialPage = 'overview';
            if (window.location.hash !== '#/overview' && window.location.hash !== '') {
                window.location.hash = '#/overview';
            }
        }
        this.navigateTo(initialPage, false);
    }
}

window.nav = new NavigationManager();
