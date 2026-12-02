#!/bin/bash
# Quick-start: activates the venv and starts the API + dashboard.
# Use this for demos after the models exist in models/saved/ (they are committed,
# or regenerate them with: bash pipeline/run_pipeline.sh).

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="$PROJECT_DIR/venv/bin/activate"

if [ ! -f "$VENV" ]; then
  echo "[!] Virtual environment not found. Create it first:"
  echo "    python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt"
  exit 1
fi

mkdir -p "$PROJECT_DIR/logs"   # gitignored, so absent in a fresh clone

echo "[*] Starting HoneyShield Dashboard..."
source "$VENV"
pkill -f "python3.*api/app.py" 2>/dev/null
sleep 1
python3 "$PROJECT_DIR/api/app.py" &
sleep 2
echo "[+] Dashboard running at: http://${HS_HOST:-127.0.0.1}:${HS_PORT:-5000}"
echo "[+] Stop with: pkill -f 'python3.*api/app.py'"
