# HoneyShield — ML-Based Honeypot Detection System

**College Minor Project | Cybersecurity + Machine Learning**

A fully automated system that detects whether a network session is a
honeypot (Cowrie) or legitimate traffic using machine learning models
trained on synthetic data, real Cowrie logs, and PCAP captures.

---

## Project Overview

| Component     | Details                                              |
|---------------|------------------------------------------------------|
| Models        | Logistic Regression, Decision Tree, Random Forest    |
| Best Model    | Random Forest (CV ROC-AUC: 94.09%)                  |
| Dataset       | 4000+ rows, 14 features, self-created                |
| Data Sources  | Synthetic (4000) + Cowrie logs + PCAP captures       |
| Backend       | Python 3.12 + Flask 3.0                              |
| Frontend      | HTML/CSS/JavaScript + Chart.js                       |
| Environment   | Ubuntu 24, VirtualBox                                |

---

## Quick Start (Demo Mode)

```bash
cd ~/honeypot_detector
bash start.sh
# Open browser: http://127.0.0.1:5000
```

## Full Pipeline (Retrain Everything)

```bash
cd ~/honeypot_detector
bash pipeline/run_pipeline.sh
# Open browser: http://127.0.0.1:5000
```

---

## Project Structure

```
honeypot_detector/
├── data/
│   ├── raw/                  Cowrie JSON logs + PCAP files
│   ├── processed/            Extracted feature CSVs
│   └── synthetic/            Script-generated dataset
├── synthetic/
│   └── generate_data.py      Creates 4000-row labeled dataset with
│                             realistic overlap and 5% noise injection
├── features/
│   ├── parse_cowrie_logs.py       Extracts features from Cowrie JSON logs
│   └── extract_pcap_features.py  Extracts features from .pcap files
├── models/
│   ├── train.py              Trains all 3 models with 5-fold CV
│   └── saved/                .pkl files, charts, metrics.json,
│                             feature_importance.json
├── api/
│   └── app.py                Flask REST API (predict, metrics, logs, charts)
├── dashboard/
│   └── index.html            Dark-theme cybersecurity dashboard UI
├── pipeline/
│   └── run_pipeline.sh       Full automation script (5 steps)
├── demo_live.py              Sends a live stream of predictions to dashboard
├── realtime_cowrie.py        Sends latest Cowrie session to the API
├── watch_cowrie.py           Watches live Cowrie log for new sessions
├── watch_legit.py            Sends legitimate traffic samples to dashboard
├── live_demo.sh              Fetches fresh Cowrie log + runs prediction
├── logs/                     Runtime + prediction + pipeline logs
├── start.sh                  Quick-start for demos
└── requirements.txt          All Python dependencies
```

---

## Features Extracted (14 total)

| Feature              | Why it matters                                       |
|----------------------|------------------------------------------------------|
| duration             | Honeypot sessions last longer (attackers explore)    |
| src_port             | Attackers use random high ports                      |
| dst_port             | Cowrie listens on 22, 2222                           |
| packet_count         | More packets in honeypot interactions                |
| byte_count           | Cowrie sends padded fake responses                   |
| failed_logins        | Honeypots allow unlimited retries                    |
| unique_commands      | Attackers probe many commands                        |
| response_time_avg    | Cowrie responds at fixed scripted intervals          |
| connection_rate      | Bots hit honeypots repeatedly                        |
| protocol_anomaly     | Honeypots accept malformed packets                   |
| banner_length        | Cowrie banner is a fixed/known length                |
| geo_distance         | Attackers come from far-away IPs                     |
| session_entropy      | Scripted responses have lower entropy                |
| port_scan_detected   | Scanners find honeypots via port scanning            |

**Top 3 most important features** (Random Forest):
1. `connection_rate` — 19.6%
2. `response_time_avg` — 17.5%
3. `byte_count` — 9.0%

---

## API Endpoints

| Method | Endpoint               | Description                      |
|--------|------------------------|----------------------------------|
| GET    | /                      | Dashboard UI                     |
| GET    | /api/health            | Server status check              |
| POST   | /api/predict           | Run prediction on 14 features    |
| GET    | /api/metrics           | Model accuracy scores            |
| GET    | /api/logs              | Last 50 predictions              |
| GET    | /api/chart/\<name\>    | Confusion matrix / comparison    |
| GET    | /api/demo              | Sample honeypot + legit test     |

---

## Model Results

| Model               | Test Accuracy | ROC-AUC  | CV ROC-AUC (5-fold)   |
|---------------------|---------------|----------|-----------------------|
| Logistic Regression | 82.17%        | 89.64%   | 90.30% ± 0.53%        |
| Decision Tree       | 77.43%        | 84.94%   | 86.88% ± 0.55%        |
| **Random Forest**   | **84.41%**    | **93.45%**| **94.09% ± 0.40%**  |

> Best model selected by cross-validation ROC-AUC (not test score) to avoid
> overfitting to a single train/test split. All three models run in parallel
> at inference time — final verdict is decided by majority vote (2 of 3).

---

## Dataset Design

The synthetic dataset is intentionally realistic — not artificially clean:

- **4000 rows**: 2000 honeypot + 2000 legitimate
- **75% core samples**: clear honeypot/legit patterns
- **25% hard/overlap samples**: VPN attackers, pen-testers, misconfigured scripts
  — cases that are genuinely ambiguous
- **5% noise injection**: random perturbations on key features to simulate
  measurement errors and mislabelled data
- **Target accuracy**: ~82–87% (a perfect score would indicate data leakage)

---

## Running the Live Demo

**Option 1 — Simulated stream** (no Cowrie VM needed):
```bash
# Terminal 1: start the dashboard
bash start.sh

# Terminal 2: stream honeypot + legit predictions
python3 demo_live.py
```

**Option 2 — Real Cowrie VM**:
```bash
# Watch for new attacker sessions in real time
python3 watch_cowrie.py

# Alongside it, send legit traffic for comparison
python3 watch_legit.py
```

---

## Adding Real Cowrie Data

1. Copy your Cowrie log file to `data/raw/cowrie.json`
2. Copy PCAP files to `data/raw/` (name honeypot files with "honeypot" in the name)
3. Run `bash pipeline/run_pipeline.sh` to retrain with real data

---

## Security Notes (API)

- Chart endpoint uses an explicit whitelist — no path traversal possible
- `/api/predict` validates all 14 feature values (type + range) before
  passing to the model
- Recent predictions list is protected with a `threading.Lock`
- Feature ranges are documented in `FEATURE_SPECS` inside `api/app.py`

---

## Dependencies

Install with: `pip install -r requirements.txt`

```
flask==3.0.0          scikit-learn==1.4.0
pandas==2.2.0         numpy==1.26.4
scapy==2.5.0          matplotlib==3.8.0
seaborn==0.13.2       joblib==1.3.2
requests==2.31.0
```
