import json

# Check the timestamp violation in arbitrated log
events = []
with open('reports/phase4/logs/arbitrated_events.jsonl') as f:
    for line in f:
        if line.strip():
            events.append(json.loads(line))
print('Total events:', len(events))

# Find violation
prev_ts = None
for i, ev in enumerate(events):
    ts = ev['timestamp']
    if prev_ts is not None and ts < prev_ts - 1e-9:
        print(f'Violation at index {i}: prev={prev_ts}, curr={ts}, delta={ts-prev_ts:.6f}')
        print(f'  Packet IDs: prev={events[i-1]["packet_id"]}, curr={ev["packet_id"]}')
        break
    prev_ts = ts

print('First 3 packet_ids:', [events[i]["packet_id"] for i in range(3)])
print('Middle 3 (around 10000):', [events[i]["packet_id"] for i in range(9998, 10001)])

# Check raw log
raw_events = []
with open('reports/phase4/logs/raw_anomalies.jsonl') as f:
    for line in f:
        if line.strip():
            raw_events.append(json.loads(line))
print(f'\nRaw log: {len(raw_events)} events')
pids = [e["packet_id"] for e in raw_events]
print(f'First 5 pids: {pids[:5]}')
print(f'Min pid: {min(pids)}, Max pid: {max(pids)}')
print(f'Unique pids: {len(set(pids))}')
