/**
 * Page Module: Cybersecurity Engine Settings
 */

const SettingsPage = {
    initialized: false,

    init() {
        if (this.initialized) return;
        this.initialized = true;

        const form = document.getElementById('settings-form');
        if (form) {
            form.addEventListener('submit', (e) => {
                e.preventDefault();
                this.saveSettings();
            });
        }
    },

    onPageActivated() {
        this.init();
        this.loadSettings();
    },

    async loadSettings() {
        try {
            const res = await window.api.get('/api/settings');
            const s = (res && res.data) || {};

            const setVal = (id, val) => {
                const el = document.getElementById(id);
                if (el && val !== undefined) el.value = val;
            };

            setVal('setting-level-a-thresh', s.level_a_threshold);
            setVal('setting-level-b-thresh', s.level_b_threshold);
            setVal('setting-host-thresh', s.host_detector_threshold);
            setVal('setting-max-upload', s.max_upload_size_mb);
            setVal('setting-interface', s.active_interface);
            setVal('setting-theme', s.theme || 'dark_soc');
        } catch (e) {
            console.error('Error loading settings:', e);
            UI.showToast(e.message, 'error');
        }
    },

    async saveSettings() {
        const getVal = (id) => document.getElementById(id)?.value;

        const payload = {
            level_a_threshold: getVal('setting-level-a-thresh'),
            level_b_threshold: getVal('setting-level-b-thresh'),
            host_detector_threshold: getVal('setting-host-thresh'),
            max_upload_size_mb: getVal('setting-max-upload'),
            active_interface: getVal('setting-interface'),
            theme: getVal('setting-theme')
        };

        try {
            const res = await window.api.post('/api/settings', payload);
            if (res.success) {
                UI.showToast('Settings saved successfully.', 'success');
            } else {
                UI.showToast(res.message || 'Failed to save settings.', 'error');
            }
        } catch (e) {
            UI.showToast(e.message, 'error');
        }
    }
};

window.nav.registerPageModule('settings', SettingsPage);
