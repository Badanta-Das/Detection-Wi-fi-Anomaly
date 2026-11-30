import json

with open("reports/phase2/processing_manifest.json", "r", encoding="utf-8") as f:
    m = json.load(f)

cached = [r for r in m["records"] if r.get("status") == "CACHED_VALID"]
print(f"Total CACHED_VALID records: {len(cached)}")
for c in cached:
    print(c["category"], c["filename"])
