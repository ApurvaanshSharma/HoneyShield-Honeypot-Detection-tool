"""
Reads the live Cowrie log, extracts the latest session,
and sends it to the dashboard as a real prediction.
"""
import json, math, os, requests
from collections import Counter, defaultdict

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG = os.environ.get("COWRIE_LOG", os.path.join(BASE_DIR, "data", "raw", "cowrie_real.json"))
API = os.environ.get("HS_API", "http://127.0.0.1:5000") + "/api/predict"

sessions = defaultdict(list)
with open(LOG) as f:
    for line in f:
        line = line.strip()
        if not line: continue
        try:
            e = json.loads(line)
            sessions[e.get("session","?")].append(e)
        except: continue

print(f"[+] Found {len(sessions)} real Cowrie sessions\n")

for sid, events in sessions.items():
    events.sort(key=lambda e: e.get("timestamp",""))
    duration = next((float(e.get("duration",0)) for e in events
                     if e.get("eventid")=="cowrie.session.closed"), 10.0)
    src_port = next((int(e.get("src_port",0)) for e in events
                     if e.get("eventid")=="cowrie.session.connect"), 54321)
    failed   = sum(1 for e in events if e.get("eventid")=="cowrie.login.failed")
    cmds     = set(e.get("input","") for e in events
                   if e.get("eventid")=="cowrie.command.input")
    text     = " ".join(cmds)
    if text:
        counts  = Counter(text)
        total   = len(text)
        entropy = round(-sum((c/total)*math.log2(c/total) for c in counts.values()), 2)
    else:
        entropy = 1.0

    payload = {
        "duration": round(duration, 2),
        "src_port": src_port, "dst_port": 2222,
        "packet_count": len(events),
        "byte_count": len(events) * 64,
        "failed_logins": failed,
        "unique_commands": len(cmds),
        "response_time_avg": round((duration*1000)/max(len(events),1), 2),
        "connection_rate": 1.0,
        "protocol_anomaly": 0,
        "banner_length": 220,
        "geo_distance": 7000.0,
        "session_entropy": entropy,
        "port_scan_detected": 0,
    }

    r = requests.post(API, json=payload, timeout=3).json()
    verdict = r["final_label"]
    conf    = r["models"]["random_forest"]["confidence"]
    icon    = "🔴 HONEYPOT" if verdict == "Honeypot" else "🟢 LEGITIMATE"
    print(f"  Session {sid[:8]}... → {icon}  (RF: {conf}%)")
    print(f"    duration={payload['duration']}s  failed_logins={failed}  commands={len(cmds)}")
    print()
