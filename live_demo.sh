#!/bin/bash
# HoneyShield Live Demo — run once after each attack against the Cowrie VM.
# Downloads the latest Cowrie log and predicts the most recent session.
#
# Required: COWRIE_LOG_URL — where the Cowrie VM serves cowrie.json, e.g.
#   COWRIE_LOG_URL=http://<cowrie-vm-ip>:8888/cowrie.json bash live_demo.sh
# Only serve that log on an isolated host-only lab network.

set -e
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

if [ -z "$COWRIE_LOG_URL" ]; then
  echo "[!] Set COWRIE_LOG_URL first, e.g.:"
  echo "    COWRIE_LOG_URL=http://192.0.2.10:8888/cowrie.json bash live_demo.sh"
  exit 1
fi

source venv/bin/activate
mkdir -p data/raw

echo "[*] Fetching latest Cowrie log..."
wget -q "$COWRIE_LOG_URL" -O data/raw/cowrie_real.json
echo "[+] Got it. Predicting..."
python3 realtime_cowrie.py
