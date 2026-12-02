"""
HoneyShield — Real-Time Cowrie Log Watcher
───────────────────────────────────────────
Watches cowrie_real.json for NEW sessions.
The moment an attacker disconnects, their session
is automatically sent to the dashboard as a prediction.

Run this while Cowrie is running on the other VM.
"""

import json, math, time, os, requests
from collections import Counter, defaultdict

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG = os.environ.get("COWRIE_LOG", os.path.join(BASE_DIR, "data", "raw", "cowrie_real.json"))
API = os.environ.get("HS_API", "http://127.0.0.1:5000") + "/api/predict"

def extract_features(events):
    events.sort(key=lambda e: e.get("timestamp", ""))

    duration = next(
        (float(e.get("duration", 0)) for e in events
         if e.get("eventid") == "cowrie.session.closed"), 10.0
    )
    src_port = next(
        (int(e.get("src_port", 0)) for e in events
         if e.get("eventid") == "cowrie.session.connect"), 54321
    )
    dst_port = next(
        (int(e.get("dst_port", 2222)) for e in events
         if e.get("eventid") == "cowrie.session.connect"), 2222
    )
    failed = sum(
        1 for e in events if e.get("eventid") == "cowrie.login.failed"
    )
    cmds = set(
        e.get("input", "") for e in events
        if e.get("eventid") == "cowrie.command.input"
    )
    byte_count = sum(
        int(e.get("bytesSent", 0)) + int(e.get("bytesReceived", 0))
        for e in events
    ) or len(events) * 64

    text = " ".join(cmds)
    if text:
        counts  = Counter(text)
        total   = len(text)
        entropy = round(
            -sum((c/total)*math.log2(c/total) for c in counts.values()), 2
        )
    else:
        entropy = 1.0

    return {
        "duration":           round(duration, 2),
        "src_port":           src_port,
        "dst_port":           dst_port,
        "packet_count":       len(events),
        "byte_count":         byte_count,
        "failed_logins":      failed,
        "unique_commands":    len(cmds),
        "response_time_avg":  round((duration*1000)/max(len(events),1), 2),
        "connection_rate":    1.0,
        "protocol_anomaly":   int(any(
            "unknown" in e.get("eventid","").lower() for e in events
        )),
        "banner_length":      220,
        "geo_distance":       7000.0,
        "session_entropy":    entropy,
        "port_scan_detected": 0,
    }

def send_prediction(features, sid):
    try:
        r = requests.post(API, json=features, timeout=3).json()
        verdict = r["final_label"]
        conf    = r["models"]["random_forest"]["confidence"]
        icon    = "🔴 HONEYPOT  " if verdict == "Honeypot" else "🟢 LEGITIMATE"
        print(f"\n  {icon}  (RF confidence: {conf}%)")
        print(f"  Session  : {sid[:12]}...")
        print(f"  Duration : {features['duration']}s")
        print(f"  Dst port : {features['dst_port']}")
        print(f"  Failed logins : {features['failed_logins']}")
        print(f"  Commands run  : {features['unique_commands']}")
        print(f"  Entropy       : {features['session_entropy']}")
        print(f"  ─────────────────────────────")
    except Exception as e:
        print(f"  [!] API error: {e}")

def watch():
    print("\n  HoneyShield — Real-Time Cowrie Watcher")
    print("  ───────────────────────────────────────")
    print("  Watching for new Cowrie sessions...")
    print("  Attack the honeypot — predictions appear instantly.")
    print("  Press Ctrl+C to stop.\n")
    print("  ─────────────────────────────")

    seen_sessions   = set()
    closed_sessions = set()

    # Load sessions already in the file (don't re-predict old ones)
    if os.path.exists(LOG):
        with open(LOG) as f:
            for line in f:
                try:
                    e = json.loads(line.strip())
                    sid = e.get("session", "")
                    seen_sessions.add(sid)
                    if e.get("eventid") == "cowrie.session.closed":
                        closed_sessions.add(sid)
                except:
                    continue
        print(f"  [*] Skipping {len(closed_sessions)} existing sessions.")
        print(f"  [*] Waiting for NEW attacks...\n")

    # Now watch for new lines continuously
    live_sessions = defaultdict(list)

    with open(LOG, "r") as f:
        f.seek(0, 2)   # Jump to END of file — only watch new lines
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
                sid   = event.get("session", "")
                eid   = event.get("eventid", "")

                live_sessions[sid].append(event)

                # When session closes → extract features → predict
                if eid == "cowrie.session.closed":
                    features = extract_features(live_sessions[sid])
                    send_prediction(features, sid)
                    del live_sessions[sid]

            except json.JSONDecodeError:
                continue

if __name__ == "__main__":
    watch()
