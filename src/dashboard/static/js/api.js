/**
 * Centralized API & Server-Sent Events (SSE) Client
 * Unified Wi-Fi & Host Network Anomaly Detection System
 */

class ApiClient {
    constructor(baseUrl = '') {
        this.baseUrl = baseUrl;
    }

    async request(endpoint, options = {}) {
        const url = `${this.baseUrl}${endpoint}`;
        const defaultHeaders = {
            'Accept': 'application/json',
        };

        if (options.body && !(options.body instanceof FormData)) {
            defaultHeaders['Content-Type'] = 'application/json';
            options.body = JSON.stringify(options.body);
        }

        const config = {
            ...options,
            headers: {
                ...defaultHeaders,
                ...(options.headers || {})
            }
        };

        try {
            const response = await fetch(url, config);
            let data = null;
            const contentType = response.headers.get('content-type') || '';
            if (contentType.includes('application/json')) {
                const rawText = await response.text();
                const sanitized = rawText
                    .replace(/:\s*Infinity\b/g, ': null')
                    .replace(/:\s*-Infinity\b/g, ': null')
                    .replace(/:\s*NaN\b/g, ': null');
                data = JSON.parse(sanitized);
            } else {
                data = await response.text();
            }

            if (!response.ok) {
                const errorMsg = (data && data.error) || (data && data.detail) || `HTTP ${response.status}: ${response.statusText}`;
                const err = new Error(errorMsg);
                err.status = response.status;
                err.statusText = response.statusText;
                err.data = data;
                throw err;
            }

            return data;
        } catch (error) {
            console.error(`API Error [${endpoint}]:`, error);
            throw error;
        }
    }

    get(endpoint, params = {}, options = {}) {
        const query = new URLSearchParams();
        Object.entries(params).forEach(([key, val]) => {
            if (val !== undefined && val !== null && val !== '') {
                query.append(key, val);
            }
        });
        const qs = query.toString() ? `?${query.toString()}` : '';
        return this.request(`${endpoint}${qs}`, { ...options, method: 'GET' });
    }

    post(endpoint, data = {}) {
        return this.request(endpoint, {
            method: 'POST',
            body: data
        });
    }

    postFormData(endpoint, formData) {
        return this.request(endpoint, {
            method: 'POST',
            body: formData
        });
    }

    patch(endpoint, data = {}) {
        return this.request(endpoint, {
            method: 'PATCH',
            body: data
        });
    }

    delete(endpoint) {
        return this.request(endpoint, { method: 'DELETE' });
    }
}

class SSEClient {
    constructor(streamUrl = '/api/stream/events') {
        this.streamUrl = streamUrl;
        this.eventSource = null;
        this.listeners = new Map();
        this.reconnectAttempts = 0;
        this.maxReconnectAttempts = 20;
        this.baseReconnectDelay = 1000;
        this.isConnected = false;
        this.isExplicitlyClosed = false;

        // Deduplication set and FIFO tracking
        this.seenEventIds = new Set();
        this.seenEventIdList = [];
        this.maxSeenIds = 1000;

        // Watchdog timer (detects stale / dead connections if silent for > 20s)
        this.lastEventTime = Date.now();
        this.watchdogInterval = null;
        this.watchdogTimeoutMs = 20000;
    }

    connect() {
        if (this.eventSource) {
            this.disconnect();
        }

        this.isExplicitlyClosed = false;
        this.lastEventTime = Date.now();
        this._startWatchdog();

        try {
            this.eventSource = new EventSource(this.streamUrl);

            this.eventSource.onopen = () => {
                this.isConnected = true;
                this.reconnectAttempts = 0;
                this.lastEventTime = Date.now();
                this._emit('connection_status', { connected: true, status: 'CONNECTED' });
            };

            this.eventSource.onerror = (err) => {
                this.isConnected = false;
                this._emit('connection_status', { connected: false, status: 'DISCONNECTED', error: err });
                if (this.eventSource) {
                    this.eventSource.close();
                    this.eventSource = null;
                }

                if (!this.isExplicitlyClosed) {
                    this._scheduleReconnect();
                }
            };

            // Register standard typed events
            const eventTypes = [
                'connected', 'keepalive', 'telemetry', 'security_alert',
                'capture_started', 'capture_live', 'capture_stopped',
                'capture_error', 'mode_changed'
            ];

            eventTypes.forEach(evtType => {
                this.eventSource.addEventListener(evtType, (e) => {
                    this.lastEventTime = Date.now();

                    if (evtType === 'keepalive') {
                        return; // Keepalive refreshed lastEventTime, no further routing needed
                    }

                    try {
                        const parsed = JSON.parse(e.data);

                        // Event deduplication check
                        const eventId = parsed.event_id || (parsed.data && parsed.data.event_id);
                        if (eventId) {
                            if (this.seenEventIds.has(eventId)) {
                                console.debug(`[SSE] Duplicate event discarded: ${eventId}`);
                                return;
                            }
                            this._recordEventId(eventId);
                        }

                        this._emit(evtType, parsed);
                    } catch (ex) {
                        this._emit(evtType, e.data);
                    }
                });
            });

        } catch (e) {
            console.error('Failed to initialize EventSource:', e);
            this._scheduleReconnect();
        }
    }

    _recordEventId(eventId) {
        this.seenEventIds.add(eventId);
        this.seenEventIdList.push(eventId);
        if (this.seenEventIdList.length > this.maxSeenIds) {
            const oldest = this.seenEventIdList.shift();
            this.seenEventIds.delete(oldest);
        }
    }

    _startWatchdog() {
        if (this.watchdogInterval) {
            clearInterval(this.watchdogInterval);
        }
        this.watchdogInterval = setInterval(() => {
            if (this.isExplicitlyClosed) return;

            const elapsed = Date.now() - this.lastEventTime;
            if (this.isConnected && elapsed > this.watchdogTimeoutMs) {
                console.warn(`[SSE] Stale connection detected (${Math.round(elapsed / 1000)}s silent). Reconnecting...`);
                this.isConnected = false;
                this._emit('connection_status', { connected: false, status: 'STALE', elapsed });
                if (this.eventSource) {
                    this.eventSource.close();
                    this.eventSource = null;
                }
                this._scheduleReconnect();
            }
        }, 5000);
    }

    _stopWatchdog() {
        if (this.watchdogInterval) {
            clearInterval(this.watchdogInterval);
            this.watchdogInterval = null;
        }
    }

    _scheduleReconnect() {
        if (this.reconnectAttempts >= this.maxReconnectAttempts) {
            console.warn('Max SSE reconnect attempts reached.');
            this._emit('connection_status', { connected: false, status: 'FAILED' });
            return;
        }

        const delay = Math.min(15000, this.baseReconnectDelay * Math.pow(1.5, this.reconnectAttempts));
        this.reconnectAttempts++;
        this._emit('connection_status', { connected: false, status: `RECONNECTING (${this.reconnectAttempts})`, delay });
        setTimeout(() => {
            if (!this.isExplicitlyClosed) {
                this.connect();
            }
        }, delay);
    }

    on(event, callback) {
        if (!this.listeners.has(event)) {
            this.listeners.set(event, []);
        }
        this.listeners.get(event).push(callback);
    }

    off(event, callback) {
        if (!this.listeners.has(event)) return;
        const list = this.listeners.get(event).filter(cb => cb !== callback);
        this.listeners.set(event, list);
    }

    _emit(event, data) {
        const cbs = this.listeners.get(event) || [];
        cbs.forEach(cb => {
            try { cb(data); } catch (e) { console.error(`Error in SSE listener for '${event}':`, e); }
        });
    }

    disconnect() {
        this.isExplicitlyClosed = true;
        this._stopWatchdog();
        if (this.eventSource) {
            this.eventSource.close();
            this.eventSource = null;
        }
        this.isConnected = false;
        this._emit('connection_status', { connected: false, status: 'CLOSED' });
    }
}

// Global instances
window.api = new ApiClient();
window.sse = new SSEClient();
