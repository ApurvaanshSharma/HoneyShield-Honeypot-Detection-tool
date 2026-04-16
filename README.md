# HoneyShield — ML-Based Honeypot Detection System

**College Minor Project | Cybersecurity + Machine Learning**

A fully automated system that detects whether a network machine is a
honeypot (Cowrie) or a legitimate system using machine learning models
trained on self-created synthetic and real network traffic data.

---

## Project Overview

| Component       | Details                                      |
|-----------------|----------------------------------------------|
| Models          | Logistic Regression, Decision Tree, Random Forest |
| Best Accuracy   | 100% (Logistic Regression & Random Forest)   |
| Dataset         | 2000+ rows, 14 features, self-created        |
| Data Sources    | Synthetic + Cowrie logs + PCAP captures      |
| Backend         | Python 3.12 + Flask 3.0                      |
| Frontend        | HTML/CSS/JavaScript + Chart.js               |
| Environment     | Ubuntu 24, VirtualBox                        |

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
honeypot_detector/
├── data/
│   ├── raw/              Cowrie JSON logs + PCAP files
│   ├── processed/        Extracted feature CSVs
│   └── synthetic/        Script-generated dataset
├── synthetic/
│   └── generate_data.py  Creates 2000-row labeled dataset
├── features/
│   ├── parse_cowrie_logs.py     Extracts features from Cowrie JSON
│   └── extract_pcap_features.py Extracts features from .pcap files
├── models/
│   ├── train.py          Trains + evaluates all 3 models
│   └── saved/            .pkl model files + charts + metrics.json
├── api/
│   └── app.py            Flask REST API (predict, metrics, logs)
├── dashboard/
│   └── index.html        Dark-theme cybersecurity dashboard UI
├── pipeline/
│   └── run_pipeline.sh   Full automation script
├── logs/                 Runtime + prediction logs
├── start.sh              Quick-start for demos
└── requirements.txt      All Python dependencies
---

## Features Extracted (14 total)

| Feature              | Why it matters                                      |
|----------------------|-----------------------------------------------------|
| duration             | Honeypot sessions last longer (attackers explore)   |
| src_port             | Attackers use random high ports                     |
| dst_port             | Cowrie listens on 22, 2222                          |
| packet_count         | More packets in honeypot interactions               |
| byte_count           | Cowrie sends padded fake responses                  |
| failed_logins        | Honeypots allow unlimited retries                   |
| unique_commands      | Attackers probe many commands                       |
| response_time_avg    | Cowrie responds at fixed scripted intervals         |
| connection_rate      | Bots hit honeypots repeatedly                       |
| protocol_anomaly     | Honeypots accept malformed packets                  |
| banner_length        | Cowrie banner is always a fixed length              |
| geo_distance         | Attackers come from far-away IPs                    |
| session_entropy      | Scripted responses have lower entropy               |
| port_scan_detected   | Scanners find honeypots via port scanning           |

---

## API Endpoints

| Method | Endpoint              | Description                      |
|--------|-----------------------|----------------------------------|
| GET    | /                     | Dashboard UI                     |
| GET    | /api/health           | Server status check              |
| POST   | /api/predict          | Run prediction on 14 features    |
| GET    | /api/metrics          | Model accuracy scores            |
| GET    | /api/logs             | Last 50 predictions              |
| GET    | /api/chart/<name>     | Confusion matrix / comparison    |
| GET    | /api/demo             | Sample honeypot + legit test     |

---

## Model Results

| Model               | Accuracy | ROC-AUC |
|---------------------|----------|---------|
| Logistic Regression | 100.0%   | 100.0%  |
| Decision Tree       | 99.75%   | 99.75%  |
| Random Forest       | 100.0%   | 100.0%  |

---

## Adding Real Cowrie Data

1. Copy your Cowrie log file to `data/raw/cowrie.json`
2. Copy PCAP files to `data/raw/` (name honeypot files with "honeypot" in name)
3. Run `bash pipeline/run_pipeline.sh` to retrain with real data

---

## Dependencies

Install with: `pip install -r requirements.txt`

- flask, scikit-learn, pandas, numpy, scapy
- matplotlib, seaborn, joblib
