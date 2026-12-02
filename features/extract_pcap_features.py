"""
PCAP Feature Extractor
─────────────────────
Reads .pcap files from data/raw/
Groups packets by (src_ip, dst_ip) connection
Extracts the same 15 features as our synthetic dataset
Saves results to data/processed/pcap_features.csv
"""

import os
import math
from collections import defaultdict, Counter

import pandas as pd
import numpy as np

# ─────────────────────────────────────────────
# PATHS
# ─────────────────────────────────────────────
BASE_DIR   = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW_DIR    = os.path.join(BASE_DIR, "data", "raw")
OUTPUT_CSV = os.path.join(BASE_DIR, "data", "processed", "pcap_features.csv")

# We import scapy here. It prints a warning sometimes — we suppress it.
import logging
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import rdpcap, IP, TCP, UDP


def extract_features_from_pcap(filepath, label):
    """
    Reads a .pcap file and extracts one row of features per
    unique (src_ip, dst_ip, dst_port) flow.

    label: 1 = honeypot traffic, 0 = legitimate traffic
    """
    print(f"  [*] Reading: {os.path.basename(filepath)}")

    try:
        packets = rdpcap(filepath)
    except Exception as e:
        print(f"  [!] Could not read file: {e}")
        return []

    # Group packets by flow: (src_ip, dst_ip, dst_port)
    # A "flow" = all packets between one pair of hosts on one port
    flows = defaultdict(list)

    for pkt in packets:
        if IP not in pkt:
            continue   # skip non-IP packets (ARP, etc.)

        src_ip  = pkt[IP].src
        dst_ip  = pkt[IP].dst

        # Get port info (TCP or UDP)
        dst_port = 0
        src_port = 0
        if TCP in pkt:
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
        elif UDP in pkt:
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport

        flow_key = (src_ip, dst_ip, dst_port)
        flows[flow_key].append({
            "time":     float(pkt.time),
            "size":     len(pkt),
            "src_port": src_port,
            "dst_port": dst_port,
            "flags":    pkt[TCP].flags if TCP in pkt else 0,
        })

    records = []

    for (src_ip, dst_ip, dst_port), pkts in flows.items():
        if len(pkts) < 2:
            continue  # Skip single-packet flows (not useful)

        pkts.sort(key=lambda p: p["time"])

        # ── duration ──────────────────────────────────────────
        duration = round(pkts[-1]["time"] - pkts[0]["time"], 2)

        # ── src_port ──────────────────────────────────────────
        src_port = pkts[0]["src_port"]

        # ── packet_count ──────────────────────────────────────
        packet_count = len(pkts)

        # ── byte_count ────────────────────────────────────────
        byte_count = sum(p["size"] for p in pkts)

        # ── failed_logins ─────────────────────────────────────
        # In PCAP we detect RST flags as proxy for failed attempts
        # TCP RST (flag = 0x04) means connection was refused/reset
        rst_count = sum(1 for p in pkts if p["flags"] & 0x04)
        failed_logins = min(rst_count, 20)

        # ── unique_commands ───────────────────────────────────
        # Not extractable from raw PCAP without decryption
        # Use packet direction changes as a rough proxy
        unique_commands = min(packet_count // 10, 30)

        # ── response_time_avg ─────────────────────────────────
        # Measure inter-packet arrival times
        if len(pkts) > 1:
            gaps = [
                pkts[i+1]["time"] - pkts[i]["time"]
                for i in range(len(pkts)-1)
            ]
            response_time_avg = round(np.mean(gaps) * 1000, 2)  # ms
        else:
            response_time_avg = 0.0

        # ── connection_rate ───────────────────────────────────
        # Connections per minute = packet_count / max(duration/60, 1)
        connection_rate = round(
            packet_count / max(duration / 60, 1), 2
        )

        # ── protocol_anomaly ──────────────────────────────────
        # Flag if SYN packets greatly outnumber SYN-ACK
        # (sign of SYN flood or scanner)
        syn_count     = sum(1 for p in pkts if p["flags"] & 0x02)
        syn_ack_count = sum(1 for p in pkts if p["flags"] == 0x12)
        protocol_anomaly = int(syn_count > syn_ack_count * 3)

        # ── banner_length ─────────────────────────────────────
        # First large packet is often the banner — use its size
        sizes = [p["size"] for p in pkts if p["size"] > 40]
        banner_length = sizes[0] if sizes else 100

        # ── geo_distance ──────────────────────────────────────
        # Without GeoIP library, use dst_port as a rough signal:
        # unusual ports suggest foreign/attacker traffic
        geo_distance = 7500.0 if dst_port in [22, 2222, 23] else 1000.0

        # ── session_entropy ───────────────────────────────────
        # Compute entropy of packet sizes (varied = human, uniform = bot)
        size_bytes = bytes([min(p["size"] % 256, 255) for p in pkts])
        counts = Counter(size_bytes)
        total  = len(size_bytes)
        if total > 1:
            entropy = -sum(
                (c / total) * math.log2(c / total)
                for c in counts.values()
            )
        else:
            entropy = 0.0
        session_entropy = round(entropy, 2)

        # ── port_scan_detected ────────────────────────────────
        # If this src_ip hits many different dst_ports, it's scanning
        all_dst_ports = set(p["dst_port"] for p in pkts)
        port_scan_detected = int(len(all_dst_ports) > 3)

        records.append({
            "duration":           duration,
            "src_port":           src_port,
            "dst_port":           dst_port,
            "packet_count":       packet_count,
            "byte_count":         byte_count,
            "failed_logins":      failed_logins,
            "unique_commands":    unique_commands,
            "response_time_avg":  response_time_avg,
            "connection_rate":    connection_rate,
            "protocol_anomaly":   protocol_anomaly,
            "banner_length":      banner_length,
            "geo_distance":       geo_distance,
            "session_entropy":    session_entropy,
            "port_scan_detected": port_scan_detected,
            "label":              label
        })

    return records


def main():
    print("[*] Scanning for .pcap files in:", RAW_DIR)
    os.makedirs(RAW_DIR, exist_ok=True)  # data/ is gitignored
    all_records = []
    pcap_found  = 0

    for filename in os.listdir(RAW_DIR):
        filepath = os.path.join(RAW_DIR, filename)

        if filename.endswith(".pcap"):
            # Determine label from filename:
            # files with "honeypot" in name → label 1
            # files with "normal" or "legit"   → label 0
            if "honeypot" in filename.lower():
                label = 1
            else:
                label = 0

            records = extract_features_from_pcap(filepath, label)
            all_records.extend(records)
            pcap_found += 1
            print(f"  └─ {len(records)} flows extracted (label={label})")

    if pcap_found == 0:
        print("[!] No .pcap files found. Generating a synthetic PCAP demo...")
        _create_demo_pcap()
        demo_path = os.path.join(RAW_DIR, "demo_honeypot.pcap")
        records = extract_features_from_pcap(demo_path, label=1)
        all_records.extend(records)
        print(f"[+] Demo PCAP parsed: {len(records)} flows")

    if not all_records:
        print("[!] No flows extracted.")
        return

    df = pd.DataFrame(all_records)
    os.makedirs(os.path.dirname(OUTPUT_CSV), exist_ok=True)  # data/ is gitignored
    df.to_csv(OUTPUT_CSV, index=False)

    print(f"\n[+] Saved to  : {OUTPUT_CSV}")
    print(f"[+] Flows     : {len(df)}")
    print(f"[+] Honeypot  : {(df['label']==1).sum()}")
    print(f"[+] Legit     : {(df['label']==0).sum()}")
    print("\n--- Sample ---")
    print(df.head(3).to_string())


def _create_demo_pcap():
    """Creates a tiny PCAP file using scapy so we can test the extractor."""
    from scapy.all import Ether, IP, TCP, wrpcap
    demo_path = os.path.join(RAW_DIR, "demo_honeypot.pcap")
    packets = []
    # Simulate a short SSH brute-force to port 2222
    for i in range(20):
        pkt = (
            Ether() /
            IP(src="10.0.0.5", dst="10.0.0.10") /
            TCP(sport=54321, dport=2222, flags="S")
        )
        pkt.time = 1000.0 + i * 0.5
        packets.append(pkt)
    # A few RST packets (failed connections)
    for i in range(5):
        rst = (
            Ether() /
            IP(src="10.0.0.10", dst="10.0.0.5") /
            TCP(sport=2222, dport=54321, flags="R")
        )
        rst.time = 1010.0 + i * 0.5
        packets.append(rst)
    wrpcap(demo_path, packets)
    print(f"[+] Demo PCAP created: {demo_path}")


if __name__ == "__main__":
    main()
