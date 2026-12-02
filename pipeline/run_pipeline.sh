#!/bin/bash
# ═══════════════════════════════════════════════════════════
#  HoneyShield — Full Automation Pipeline
#  Usage: bash pipeline/run_pipeline.sh
#  Runs: data generation → feature extraction → training → dashboard
# ═══════════════════════════════════════════════════════════

# Color codes for terminal output
RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'  # No Color (reset)

# Get the absolute path of the project root
# (works no matter where you run this script from)
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="$PROJECT_DIR/venv/bin/activate"
LOG="$PROJECT_DIR/logs/pipeline.log"

# logs/ and data/ are gitignored, so they don't exist in a fresh clone.
mkdir -p "$PROJECT_DIR/logs" "$PROJECT_DIR/data/raw" \
         "$PROJECT_DIR/data/processed" "$PROJECT_DIR/data/synthetic"

# Timestamp for log entries
ts() { date '+%Y-%m-%d %H:%M:%S'; }

# Print a styled step header
step() {
  echo ""
  echo -e "${CYAN}${BOLD}┌─────────────────────────────────────────┐${NC}"
  echo -e "${CYAN}${BOLD}│  $1${NC}"
  echo -e "${CYAN}${BOLD}└─────────────────────────────────────────┘${NC}"
}

# Print success message
ok()   { echo -e "${GREEN}  ✔  $1${NC}"; echo "$(ts) [OK]  $1" >> "$LOG"; }

# Print error message and exit
fail() { echo -e "${RED}  ✘  $1${NC}"; echo "$(ts) [FAIL] $1" >> "$LOG"; exit 1; }

# Print info message
info() { echo -e "${YELLOW}  ▸  $1${NC}"; echo "$(ts) [INFO] $1" >> "$LOG"; }

# ───────────────────────────────────────────────────────────
# BANNER
# ───────────────────────────────────────────────────────────
clear
echo -e "${GREEN}${BOLD}"
echo "  ██╗  ██╗ ██████╗ ███╗   ██╗███████╗██╗   ██╗"
echo "  ██║  ██║██╔═══██╗████╗  ██║██╔════╝╚██╗ ██╔╝"
echo "  ███████║██║   ██║██╔██╗ ██║█████╗   ╚████╔╝ "
echo "  ██╔══██║██║   ██║██║╚██╗██║██╔══╝    ╚██╔╝  "
echo "  ██║  ██║╚██████╔╝██║ ╚████║███████╗   ██║   "
echo "  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝   "
echo -e "${NC}"
echo -e "${CYAN}  ML Honeypot Detection System — Full Pipeline${NC}"
echo -e "${YELLOW}  $(ts)${NC}"
echo ""

# ───────────────────────────────────────────────────────────
# STEP 0 — Check virtual environment exists
# ───────────────────────────────────────────────────────────
step "STEP 0 — Environment check"

if [ ! -f "$VENV" ]; then
  fail "Virtual environment not found at $VENV. Run: python3 -m venv venv"
fi

source "$VENV"
ok "Virtual environment activated"

if ! python3 -c "import flask, sklearn, pandas" 2>/dev/null; then
  fail "Required packages missing. Run: pip install -r requirements.txt"
fi
ok "All packages available"

# Kill any previously running Flask server on port 5000
pkill -f "python3.*app.py" 2>/dev/null
sleep 1

# ───────────────────────────────────────────────────────────
# STEP 1 — Generate synthetic dataset
# ───────────────────────────────────────────────────────────
step "STEP 1 — Synthetic data generation"

info "Generating 4000-row synthetic dataset..."
python3 "$PROJECT_DIR/synthetic/generate_data.py" >> "$LOG" 2>&1

if [ -f "$PROJECT_DIR/data/synthetic/synthetic_dataset.csv" ]; then
  ROWS=$(wc -l < "$PROJECT_DIR/data/synthetic/synthetic_dataset.csv")
  ok "Synthetic dataset ready — $ROWS rows (including header)"
else
  fail "Synthetic dataset not created"
fi

# ───────────────────────────────────────────────────────────
# STEP 2 — Parse Cowrie logs
# ───────────────────────────────────────────────────────────
step "STEP 2 — Cowrie log parsing"

info "Parsing Cowrie JSON logs from data/raw/..."
python3 "$PROJECT_DIR/features/parse_cowrie_logs.py" >> "$LOG" 2>&1

if [ -f "$PROJECT_DIR/data/processed/cowrie_features.csv" ]; then
  ROWS=$(wc -l < "$PROJECT_DIR/data/processed/cowrie_features.csv")
  ok "Cowrie features extracted — $ROWS sessions"
else
  fail "Cowrie features CSV not created"
fi

# ───────────────────────────────────────────────────────────
# STEP 3 — Extract PCAP features
# ───────────────────────────────────────────────────────────
step "STEP 3 — PCAP feature extraction"

info "Extracting features from .pcap files..."
python3 "$PROJECT_DIR/features/extract_pcap_features.py" >> "$LOG" 2>&1

if [ -f "$PROJECT_DIR/data/processed/pcap_features.csv" ]; then
  ROWS=$(wc -l < "$PROJECT_DIR/data/processed/pcap_features.csv")
  ok "PCAP features extracted — $ROWS flows"
else
  fail "PCAP features CSV not created"
fi

# ───────────────────────────────────────────────────────────
# STEP 4 — Train ML models
# ───────────────────────────────────────────────────────────
step "STEP 4 — ML model training"

info "Training Logistic Regression, Decision Tree, Random Forest..."
python3 "$PROJECT_DIR/models/train.py" >> "$LOG" 2>&1

# Check all three models were saved
MODELS_OK=true
for m in logistic_regression decision_tree random_forest scaler; do
  if [ ! -f "$PROJECT_DIR/models/saved/${m}.pkl" ]; then
    MODELS_OK=false
    fail "Model file missing: ${m}.pkl"
  fi
done

if $MODELS_OK; then
  ok "All 3 models trained and saved"
  # Show accuracies from metrics.json
  if [ -f "$PROJECT_DIR/models/saved/metrics.json" ]; then
    LR=$(python3 -c "import json; d=json.load(open('$PROJECT_DIR/models/saved/metrics.json')); print(d['Logistic Regression']['accuracy'])")
    DT=$(python3 -c "import json; d=json.load(open('$PROJECT_DIR/models/saved/metrics.json')); print(d['Decision Tree']['accuracy'])")
    RF=$(python3 -c "import json; d=json.load(open('$PROJECT_DIR/models/saved/metrics.json')); print(d['Random Forest']['accuracy'])")
    info "Logistic Regression : ${LR}%"
    info "Decision Tree       : ${DT}%"
    info "Random Forest       : ${RF}%"
  fi
fi

# ───────────────────────────────────────────────────────────
# STEP 5 — Start Flask API + Dashboard
# ───────────────────────────────────────────────────────────
step "STEP 5 — Launching Dashboard"

info "Starting Flask API server..."
python3 "$PROJECT_DIR/api/app.py" > "$PROJECT_DIR/logs/flask.log" 2>&1 &
FLASK_PID=$!

# Wait up to 10 seconds for Flask to start
for i in {1..10}; do
  sleep 1
  if curl -s http://127.0.0.1:5000/api/health > /dev/null 2>&1; then
    ok "Flask server started (PID: $FLASK_PID)"
    break
  fi
  if [ $i -eq 10 ]; then
    fail "Flask server did not start in time. Check logs/flask.log"
  fi
done

# ───────────────────────────────────────────────────────────
# DONE
# ───────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}${BOLD}═══════════════════════════════════════════════${NC}"
echo -e "${GREEN}${BOLD}   Pipeline complete.${NC}"
echo -e "${GREEN}${BOLD}═══════════════════════════════════════════════${NC}"
echo ""
echo -e "  ${CYAN}Dashboard  :${NC} http://127.0.0.1:5000"
echo -e "  ${CYAN}API Health :${NC} http://127.0.0.1:5000/api/health"
echo -e "  ${CYAN}Pipeline log:${NC} logs/pipeline.log"
echo ""
echo -e "  ${YELLOW}To stop the server:${NC} pkill -f 'python3.*app.py'"
echo ""
echo "$(ts) [OK] Full pipeline complete" >> "$LOG"
