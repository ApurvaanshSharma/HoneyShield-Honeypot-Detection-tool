"""
HoneyShield — Legitimate Traffic Sender
────────────────────────────────────────
Sends realistic legitimate session data to the dashboard.
Run alongside watch_cowrie.py to show the contrast.
"""
import requests, random, time

API = "http://127.0.0.1:5000/api/predict"

LEGIT_PROFILES = [
    {
        "name": "Developer SSH session",
        "duration": 8.5,  "src_port": 51234, "dst_port": 22,
        "packet_count": 22, "byte_count": 1100, "failed_logins": 0,
        "unique_commands": 4, "response_time_avg": 35.0,
        "connection_rate": 1.1, "protocol_anomaly": 0,
        "banner_length": 158, "geo_distance": 420.0,
        "session_entropy": 4.8, "port_scan_detected": 0,
    },
    {
        "name": "Web server health check",
        "duration": 2.1,  "src_port": 60001, "dst_port": 80,
        "packet_count": 8,  "byte_count": 512,  "failed_logins": 0,
        "unique_commands": 1, "response_time_avg": 18.0,
        "connection_rate": 0.8, "protocol_anomaly": 0,
        "banner_length": 140, "geo_distance": 200.0,
        "session_entropy": 5.1, "port_scan_detected": 0,
    },
    {
        "name": "Admin SSH login",
        "duration": 15.3, "src_port": 48900, "dst_port": 22,
        "packet_count": 30, "byte_count": 1800, "failed_logins": 1,
        "unique_commands": 6, "response_time_avg": 45.0,
        "connection_rate": 1.3, "protocol_anomaly": 0,
        "banner_length": 162, "geo_distance": 650.0,
        "session_entropy": 4.5, "port_scan_detected": 0,
    },
    {
        "name": "HTTPS encrypted traffic",
        "duration": 3.8,  "src_port": 55120, "dst_port": 443,
        "packet_count": 12, "byte_count": 900,  "failed_logins": 0,
        "unique_commands": 2, "response_time_avg": 22.0,
        "connection_rate": 0.9, "protocol_anomaly": 0,
        "banner_length": 145, "geo_distance": 310.0,
        "session_entropy": 5.3, "port_scan_detected": 0,
    },
]

print("\n  HoneyShield — Legitimate Traffic Sender")
print("  ─────────────────────────────────────────")
print("  Sending legit sessions every 8 seconds.")
print("  Watch dashboard for GREEN entries.")
print("  Press Ctrl+C to stop.\n")
print("  ─────────────────────────────")

count = 0
try:
    while True:
        profile = LEGIT_PROFILES[count % len(LEGIT_PROFILES)]
        # Add slight randomness so each looks unique
        payload = profile.copy()
        payload["duration"]       = round(profile["duration"] + random.uniform(-1, 1), 2)
        payload["src_port"]       = random.randint(45000, 65000)
        payload["session_entropy"]= round(profile["session_entropy"] + random.uniform(-0.3, 0.3), 2)

        try:
            r = requests.post(API, json=payload, timeout=3).json()
            verdict = r["final_label"]
            conf    = r["models"]["random_forest"]["confidence"]
            icon    = "🟢 LEGITIMATE" if verdict == "Legitimate" else "🔴 HONEYPOT"
            print(f"  {icon}  (RF: {conf}%)  ← {profile['name']}")
        except Exception as e:
            print(f"  [!] API error: {e}")

        count += 1
        time.sleep(8)
except KeyboardInterrupt:
    print(f"\n  Stopped after {count} legitimate sessions sent.")
