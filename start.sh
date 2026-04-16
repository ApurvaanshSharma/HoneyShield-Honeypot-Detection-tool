#!/bin/bash
# Quick-start: activates venv and starts the dashboard
# Use this for demos after the first full pipeline run

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[*] Starting HoneyShield Dashboard..."
source "$PROJECT_DIR/venv/bin/activate"
pkill -f "python3.*app.py" 2>/dev/null
sleep 1
python3 "$PROJECT_DIR/api/app.py" &
sleep 2
echo "[+] Dashboard running at: http://127.0.0.1:5000"
echo "[+] Stop with: pkill -f 'python3.*app.py'"
