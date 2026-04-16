"""
HoneyShield Live Demo Simulator
────────────────────────────────
Sends a continuous stream of realistic predictions to the dashboard.
Run this while the dashboard is open — faculty will see live detections.
"""

import requests
import random
import time
import sys

API = "http://127.0.0.1:5000/api/predict"

def honeypot_sample():
    """Generate a realistic honeypot session with slight randomness each time."""
    return {
        "duration":           round(random.uniform(35, 90), 2),
        "src_port":           random.randint(40000, 65000),
        "dst_port":           random.choice([2222, 2222, 22, 23]),
        "packet_count":       random.randint(60, 120),
        "byte_count":         random.randint(3500, 8000),
        "failed_logins":      random.randint(8, 20),
        "unique_commands":    random.randint(12, 30),
        "response_time_avg":  round(random.uniform(90, 140), 2),
        "connection_rate":    round(random.uniform(6, 12), 2),
        "protocol_anomaly":   random.choice([1, 1, 1, 0]),
        "banner_length":      random.randint(215, 225),
        "geo_distance":       round(random.uniform(6000, 12000), 2),
        "session_entropy":    round(random.uniform(1.8, 3.0), 2),
        "port_scan_detected": random.choice([1, 1, 0]),
    }

def legit_sample():
    """Generate a realistic legitimate session with slight randomness each time."""
    return {
        "duration":           round(random.uniform(5, 25), 2),
        "src_port":           random.randint(40000, 65000),
        "dst_port":           random.choice([22, 80, 443]),
        "packet_count":       random.randint(10, 40),
        "byte_count":         random.randint(500, 2000),
        "failed_logins":      random.randint(0, 2),
        "unique_commands":    random.randint(1, 6),
        "response_time_avg":  round(random.uniform(20, 70), 2),
        "connection_rate":    round(random.uniform(0.5, 2.5), 2),
        "protocol_anomaly":   random.choice([0, 0, 0, 1]),
        "banner_length":      random.randint(120, 190),
        "geo_distance":       round(random.uniform(100, 2000), 2),
        "session_entropy":    round(random.uniform(3.8, 5.5), 2),
        "port_scan_detected": random.choice([0, 0, 1]),
    }

# Sequence: mix of honeypot and legit for a realistic demo
SEQUENCE = [
    ("HONEYPOT",   honeypot_sample),
    ("LEGITIMATE", legit_sample),
    ("HONEYPOT",   honeypot_sample),
    ("HONEYPOT",   honeypot_sample),
    ("LEGITIMATE", legit_sample),
    ("LEGITIMATE", legit_sample),
    ("HONEYPOT",   honeypot_sample),
    ("LEGITIMATE", legit_sample),
    ("HONEYPOT",   honeypot_sample),
    ("LEGITIMATE", legit_sample),
]

print("\n  HoneyShield — Live Demo Simulator")
print("  ────────────────────────────────")
print("  Sending traffic to dashboard at http://127.0.0.1:5000")
print("  Watch the Prediction Log fill up live.")
print("  Press Ctrl+C to stop.\n")

count = 0
try:
    while True:
        # Pick next in sequence, loop when exhausted
        label, fn = SEQUENCE[count % len(SEQUENCE)]
        data = fn()

        try:
            r = requests.post(API, json=data, timeout=3)
            result = r.json()
            verdict    = result.get("final_label", "?")
            rf_conf    = result["models"]["random_forest"]["confidence"]
            dst_port   = data["dst_port"]
            failed     = data["failed_logins"]
            icon = "🔴" if verdict == "Honeypot" else "🟢"
            print(f"  {icon}  [{count+1:02d}]  {verdict:<12}  "
                  f"RF: {rf_conf:5.1f}%  |  "
                  f"dst:{dst_port}  failed_logins:{failed}")
        except Exception as e:
            print(f"  [!] API error: {e} — is Flask running?")

        count += 1
        time.sleep(3)   # Send one prediction every 3 seconds

except KeyboardInterrupt:
    print(f"\n  Stopped after {count} predictions.")
