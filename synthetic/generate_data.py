"""
Synthetic Dataset Generator — Realistic Version
────────────────────────────────────────────────
Key changes from original:
  - Wider standard deviations on all features so classes overlap
  - Overlap-forcing minority samples (~12% of each class are "hard" cases)
  - Binary features (port_scan, protocol_anomaly) have realistic, closer probabilities
  - ~5% of rows get random noise injected to simulate mislabelled / edge-case traffic
  - Target accuracy should land ~85-92%, not 99-100%
"""

import numpy as np
import pandas as pd
import os

np.random.seed(42)

NUM_SAMPLES = 4000          # Bigger dataset: 2000 honeypot + 2000 legit
HALF        = NUM_SAMPLES // 2

print("[*] Generating realistic synthetic dataset...")

# ─────────────────────────────────────────────────────────────────────────────
# HELPER: build a DataFrame block, then inject "hard" overlap rows on top
# ─────────────────────────────────────────────────────────────────────────────

def _hp_core(n):
    """Typical honeypot session."""
    return pd.DataFrame({
        # Attackers explore longer — but some are quick scanners
        "duration":           np.random.normal(45, 22, n).clip(2, 180),

        "src_port":           np.random.randint(1024, 65535, n),

        # Cowrie: mostly 22/2222, but also 23, 3389
        "dst_port":           np.random.choice([22, 2222, 23, 3389], n,
                                               p=[0.45, 0.30, 0.15, 0.10]),

        "packet_count":       np.random.normal(75, 35, n).clip(5, 300).astype(int),
        "byte_count":         np.random.normal(5000, 2500, n).clip(200, 20000).astype(int),

        # Many failed logins — but some attackers have working creds immediately
        "failed_logins":      np.random.normal(10, 7, n).clip(0, 40).astype(int),

        # Many commands — but short probes exist too
        "unique_commands":    np.random.normal(15, 8, n).clip(0, 60).astype(int),

        # Cowrie replies are scripted — low but not zero variance
        "response_time_avg":  np.random.normal(115, 35, n).clip(20, 400),

        # Bots hit many times per minute
        "connection_rate":    np.random.normal(7, 4, n).clip(0.5, 25),

        # Anomalous protocol — common but not universal
        "protocol_anomaly":   np.random.choice([0, 1], n, p=[0.35, 0.65]),

        # Fixed banner length — but add some variance for different Cowrie versions
        "banner_length":      np.random.normal(218, 30, n).clip(140, 300).astype(int),

        # Attackers are often remote, but VPNs/proxies bring this down
        "geo_distance":       np.random.normal(6500, 3500, n).clip(50, 15000),

        # Scripted sessions — lower entropy on average, but not uniformly
        "session_entropy":    np.random.normal(2.7, 0.9, n).clip(0.5, 5.0),

        # Port scanning is common but not guaranteed
        "port_scan_detected": np.random.choice([0, 1], n, p=[0.40, 0.60]),

        "label": 1
    })


def _legit_core(n):
    """Typical legitimate session."""
    return pd.DataFrame({
        "duration":           np.random.normal(14, 12, n).clip(0.5, 90),
        "src_port":           np.random.randint(1024, 65535, n),

        # Real traffic — standard ports, also non-SSH
        "dst_port":           np.random.choice([22, 80, 443, 8080, 3306], n,
                                               p=[0.35, 0.25, 0.20, 0.10, 0.10]),

        "packet_count":       np.random.normal(28, 18, n).clip(2, 120).astype(int),
        "byte_count":         np.random.normal(1400, 800, n).clip(80, 8000).astype(int),

        # Usually 0 failed logins, occasionally 1-3 (typos)
        "failed_logins":      np.random.choice(
                                  [0, 1, 2, 3, 4, 5], n,
                                  p=[0.65, 0.20, 0.08, 0.04, 0.02, 0.01]),

        "unique_commands":    np.random.normal(5, 4, n).clip(0, 25).astype(int),

        # Real OS varies more under load
        "response_time_avg":  np.random.normal(50, 40, n).clip(2, 300),

        "connection_rate":    np.random.normal(1.8, 1.2, n).clip(0.1, 8),

        # Real systems reject bad protocol — but misconfigurations exist
        "protocol_anomaly":   np.random.choice([0, 1], n, p=[0.82, 0.18]),

        # Real banners vary by OS / distro / config
        "banner_length":      np.random.normal(165, 55, n).clip(60, 320).astype(int),

        # Mostly local/regional, but remote workers, cloud ops, etc.
        "geo_distance":       np.random.normal(2000, 1800, n).clip(10, 12000),

        # Human sessions: higher entropy on average
        "session_entropy":    np.random.normal(4.0, 0.9, n).clip(1.5, 6.5),

        # Security scanners / admins sometimes port-scan legitimately
        "port_scan_detected": np.random.choice([0, 1], n, p=[0.80, 0.20]),

        "label": 0
    })


# ─────────────────────────────────────────────────────────────────────────────
# HARD / OVERLAP SAMPLES
# These are the cases that confuse classifiers — exactly what we need
# ─────────────────────────────────────────────────────────────────────────────

def _hp_hard(n):
    """
    Honeypot sessions that look deceptively legitimate:
      - VPN/proxy attacker → low geo_distance
      - Fast credential-stuffing → low duration, few commands
      - Attacker using known valid creds → zero failed_logins
    """
    return pd.DataFrame({
        "duration":           np.random.normal(12, 8, n).clip(1, 50),
        "src_port":           np.random.randint(1024, 65535, n),
        "dst_port":           np.random.choice([22, 2222], n, p=[0.7, 0.3]),
        "packet_count":       np.random.normal(30, 15, n).clip(5, 80).astype(int),
        "byte_count":         np.random.normal(1800, 600, n).clip(300, 6000).astype(int),
        "failed_logins":      np.random.choice([0, 1, 2], n, p=[0.5, 0.3, 0.2]),
        "unique_commands":    np.random.normal(6, 4, n).clip(1, 20).astype(int),
        "response_time_avg":  np.random.normal(80, 30, n).clip(15, 200),
        "connection_rate":    np.random.normal(3, 2, n).clip(0.5, 10),
        "protocol_anomaly":   np.random.choice([0, 1], n, p=[0.55, 0.45]),
        "banner_length":      np.random.normal(190, 40, n).clip(100, 280).astype(int),
        # VPN/proxy — attacker looks local
        "geo_distance":       np.random.normal(1200, 900, n).clip(50, 5000),
        "session_entropy":    np.random.normal(3.5, 0.7, n).clip(1.5, 5.5),
        "port_scan_detected": np.random.choice([0, 1], n, p=[0.55, 0.45]),
        "label": 1
    })


def _legit_hard(n):
    """
    Legitimate sessions that look suspicious:
      - Pen-testers / sysadmins → port scans, many commands
      - Remote workers from far away → high geo_distance
      - Misconfigured scripts → many failed logins
    """
    return pd.DataFrame({
        "duration":           np.random.normal(40, 20, n).clip(5, 120),
        "src_port":           np.random.randint(1024, 65535, n),
        "dst_port":           np.random.choice([22, 2222, 80], n, p=[0.6, 0.2, 0.2]),
        "packet_count":       np.random.normal(65, 30, n).clip(10, 180).astype(int),
        "byte_count":         np.random.normal(4000, 1500, n).clip(400, 12000).astype(int),
        # Misconfigured SSH key / broken script → many failed logins
        "failed_logins":      np.random.normal(7, 4, n).clip(2, 20).astype(int),
        "unique_commands":    np.random.normal(12, 5, n).clip(3, 35).astype(int),
        "response_time_avg":  np.random.normal(100, 40, n).clip(10, 280),
        "connection_rate":    np.random.normal(5, 2.5, n).clip(1, 15),
        "protocol_anomaly":   np.random.choice([0, 1], n, p=[0.60, 0.40]),
        "banner_length":      np.random.normal(200, 45, n).clip(100, 300).astype(int),
        # Travelling employee / cloud region far away
        "geo_distance":       np.random.normal(7000, 2500, n).clip(1000, 14000),
        "session_entropy":    np.random.normal(3.2, 0.8, n).clip(1.5, 5.5),
        # Pen-tester or network admin running nmap
        "port_scan_detected": np.random.choice([0, 1], n, p=[0.40, 0.60]),
        "label": 0
    })


# ─────────────────────────────────────────────────────────────────────────────
# BUILD DATASET
# 75% core + 25% hard overlap for each class
# ─────────────────────────────────────────────────────────────────────────────
CORE_N = int(HALF * 0.75)   # 1500 typical per class
HARD_N = HALF - CORE_N      # 500  hard/overlap per class

honeypot = pd.concat([_hp_core(CORE_N),    _hp_hard(HARD_N)],    ignore_index=True)
legit    = pd.concat([_legit_core(CORE_N), _legit_hard(HARD_N)], ignore_index=True)

dataset = pd.concat([honeypot, legit], ignore_index=True)
dataset = dataset.sample(frac=1, random_state=42).reset_index(drop=True)


# ─────────────────────────────────────────────────────────────────────────────
# NOISE INJECTION  (~5% of rows)
# Randomly perturb feature values to simulate measurement errors,
# mislabelled data, and edge cases the model shouldn't overfit to
# ─────────────────────────────────────────────────────────────────────────────
NOISE_FRAC    = 0.05
NOISE_COLS    = ["duration", "failed_logins", "unique_commands",
                 "response_time_avg", "geo_distance", "session_entropy",
                 "packet_count", "byte_count"]

n_noisy = int(len(dataset) * NOISE_FRAC)
noisy_idx = np.random.choice(dataset.index, size=n_noisy, replace=False)

for col in NOISE_COLS:
    col_std = dataset[col].std()
    dataset.loc[noisy_idx, col] += np.random.normal(0, col_std * 0.5, size=n_noisy)

# Re-clip after noise (avoid impossible values)
dataset["duration"]           = dataset["duration"].clip(0.5, 200)
dataset["failed_logins"]      = dataset["failed_logins"].clip(0, 45).round().astype(int)
dataset["unique_commands"]    = dataset["unique_commands"].clip(0, 65).round().astype(int)
dataset["response_time_avg"]  = dataset["response_time_avg"].clip(1, 500)
dataset["geo_distance"]       = dataset["geo_distance"].clip(10, 15000)
dataset["session_entropy"]    = dataset["session_entropy"].clip(0.1, 7.0)
dataset["packet_count"]       = dataset["packet_count"].clip(1, 400).round().astype(int)
dataset["byte_count"]         = dataset["byte_count"].clip(50, 25000).round().astype(int)


# ─────────────────────────────────────────────────────────────────────────────
# ROUND FLOATS & SAVE
# ─────────────────────────────────────────────────────────────────────────────
float_cols = ["duration", "response_time_avg", "connection_rate",
              "geo_distance", "session_entropy"]
dataset[float_cols] = dataset[float_cols].round(2)

output_path = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "synthetic", "synthetic_dataset.csv"
)

os.makedirs(os.path.dirname(output_path), exist_ok=True)  # data/ is gitignored
dataset.to_csv(output_path, index=False)

print(f"[+] Dataset saved  : {output_path}")
print(f"[+] Total rows     : {len(dataset)}")
print(f"[+] Honeypot (1)   : {(dataset['label'] == 1).sum()}")
print(f"[+] Legit    (0)   : {(dataset['label'] == 0).sum()}")
print(f"[+] Noisy rows     : {n_noisy} ({NOISE_FRAC*100:.0f}%)")
print(f"\n--- Class distribution check (key features) ---")
for col in ["geo_distance", "failed_logins", "session_entropy", "port_scan_detected"]:
    h = dataset.loc[dataset.label==1, col].mean()
    l = dataset.loc[dataset.label==0, col].mean()
    print(f"  {col:25s}  honey={h:.1f}  legit={l:.1f}")
print("\n--- Sample (first 3 rows) ---")
print(dataset.head(3).to_string())
