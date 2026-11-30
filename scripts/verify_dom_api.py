import sys
sys.path.insert(0, ".")
from src.dashboard.app import create_app

app = create_app()
client = app.test_client()

# 1. Main Dashboard page
res = client.get('/')
print(f"GET / -> {res.status_code} (length={len(res.data)})")
assert res.status_code == 200
html = res.data.decode('utf-8')

elements = [
    'id="page-anomaly-investigation"',
    'id="inv-active-selector"',
    'id="inv-active-banner"',
    'id="inv-banner-title"',
    'id="inv-tab-pane-overview"',
    'id="inv-tab-pane-timeline"',
    'id="inv-tab-pane-events"',
    'id="inv-tab-pane-evidence"',
    'id="inv-tab-pane-hypotheses"',
    'id="inv-tab-pane-notes"',
    'id="inv-tab-pane-reports"',
    'id="inv-tab-pane-audit"',
    'id="investigation-filter-form"',
    'id="investigation-events-tbody"',
    'id="inv-evidence-tbody"',
    'id="inv-reports-tbody"'
]
for el in elements:
    assert el in html, f"Missing {el} in HTML!"
print(f"All {len(elements)} core UI element IDs verified in rendered HTML!")

# 2. Check Static JS assets
for js_asset in [
    '/static/js/pages/anomaly_investigation.js',
    '/static/js/api.js',
    '/static/js/app.js',
    '/static/js/components.js',
    '/static/js/navigation.js'
]:
    r = client.get(js_asset)
    assert r.status_code == 200, f"Failed loading {js_asset}"
    assert len(r.data) > 100, f"Empty asset: {js_asset}"
print("All static JavaScript assets verified (200 OK, non-empty)!")

# 3. Check APIs
r_inv = client.get('/api/investigations')
assert r_inv.status_code == 200
inv_list = r_inv.get_json()['data']
print(f"GET /api/investigations -> 200 OK (total={r_inv.get_json()['total']}, count={len(inv_list)})")

if inv_list:
    sample_id = inv_list[0]['investigation_id']
    r_detail = client.get(f'/api/investigations/{sample_id}')
    assert r_detail.status_code == 200
    print(f"GET /api/investigations/{sample_id} -> 200 OK")

    r_tl = client.get(f'/api/investigations/{sample_id}/timeline')
    assert r_tl.status_code == 200
    print(f"GET /api/investigations/{sample_id}/timeline -> 200 OK ({len(r_tl.get_json()['data'])} entries)")

    r_evd = client.get(f'/api/investigations/{sample_id}/evidence')
    assert r_evd.status_code == 200
    print(f"GET /api/investigations/{sample_id}/evidence -> 200 OK ({len(r_evd.get_json()['data'])} items)")

    r_hyp = client.get(f'/api/investigations/{sample_id}/hypotheses')
    assert r_hyp.status_code == 200
    print(f"GET /api/investigations/{sample_id}/hypotheses -> 200 OK ({len(r_hyp.get_json()['data'])} hypotheses)")

    r_notes = client.get(f'/api/investigations/{sample_id}/notes')
    assert r_notes.status_code == 200
    print(f"GET /api/investigations/{sample_id}/notes -> 200 OK ({len(r_notes.get_json()['data'])} notes)")

    r_rep = client.get(f'/api/investigations/{sample_id}/reports')
    assert r_rep.status_code == 200
    print(f"GET /api/investigations/{sample_id}/reports -> 200 OK ({len(r_rep.get_json()['data'])} reports)")

print("\n>>> DOM, ASSET, AND REST API INTEGRATION VERIFIED 100% <<<")
