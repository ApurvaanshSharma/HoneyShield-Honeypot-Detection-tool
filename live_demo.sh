#!/bin/bash
# HoneyShield Live Demo — after each attack, run this once
# Downloads fresh Cowrie log + predicts latest session

cd ~/honeypot_detector
source venv/bin/activate

echo "[*] Fetching latest Cowrie log..."
wget -q http://192.168.56.102:8888/cowrie.json \
     -O data/raw/cowrie_real.json && \
echo "[+] Got it. Predicting..." && \
python3 realtime_cowrie.py
