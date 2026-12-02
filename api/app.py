"""
HoneyShield Flask API — Improved Version
─────────────────────────────────────────
Changes from original:
  - Chart endpoint now uses an explicit whitelist (no path traversal)
  - /api/predict validates feature value ranges before passing to model
  - recent_predictions protected with a threading.Lock
  - Input sanitisation helper centralised in one place
"""

import os
import json
import hashlib
import logging
import warnings
import datetime
import threading
warnings.filterwarnings("ignore")

import numpy as np
import joblib
from flask import Flask, request, jsonify, send_file

# ─────────────────────────────────────────────
# PATHS
# ─────────────────────────────────────────────
BASE_DIR  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAVED_DIR = os.path.join(BASE_DIR, "models", "saved")
DASH_DIR  = os.path.join(BASE_DIR, "dashboard")
LOG_FILE  = os.path.join(BASE_DIR, "logs", "predictions.log")

# Network binding. Defaults to loopback so the API is not reachable from other
# machines on the same network. Set HS_HOST=0.0.0.0 only on an isolated lab network.
HOST = os.environ.get("HS_HOST", "127.0.0.1")
PORT = int(os.environ.get("HS_PORT", "5000"))

# ─────────────────────────────────────────────
# FEATURE DEFINITIONS + VALID RANGES
# Each entry: feature_name -> (min_allowed, max_allowed, type)
# Values outside this range are rejected with a 400 error.
# Ranges are intentionally wide — these are sanity checks, not
# tight constraints. They catch garbage like src_port=999999.
# ─────────────────────────────────────────────
FEATURE_SPECS = {
    "duration":           (0.0,     3600.0,  float),
    "src_port":           (0,       65535,   int),
    "dst_port":           (0,       65535,   int),
    "packet_count":       (1,       100000,  int),
    "byte_count":         (1,       10**8,   int),
    "failed_logins":      (0,       1000,    int),
    "unique_commands":    (0,       500,     int),
    "response_time_avg":  (0.0,     60000.0, float),
    "connection_rate":    (0.0,     10000.0, float),
    "protocol_anomaly":   (0,       1,       int),
    "banner_length":      (0,       65535,   int),
    "geo_distance":       (0.0,     40100.0, float),   # Earth circumference ~40k km
    "session_entropy":    (0.0,     20.0,    float),
    "port_scan_detected": (0,       1,       int),
}

FEATURES = list(FEATURE_SPECS.keys())

# Exact set of chart filenames the API will serve — no user-controlled path
VALID_CHARTS = frozenset({
    "model_comparison",
    "cm_random_forest",
    "cm_decision_tree",
    "cm_logistic_regression",
    "feature_importance",
})

# ─────────────────────────────────────────────
# FLASK APP SETUP
# ─────────────────────────────────────────────
app = Flask(__name__, static_folder=DASH_DIR)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # a prediction request is ~500 bytes

# logs/ is gitignored, so it does not exist in a fresh clone.
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)

# ─────────────────────────────────────────────
# LOAD MODELS AT STARTUP
# ─────────────────────────────────────────────
# .pkl files are pickles: loading a tampered one executes arbitrary code.
# Each file is checked against models/saved/SHA256SUMS (written by
# models/train.py) before it is unpickled.
CHECKSUM_FILE = os.path.join(SAVED_DIR, "SHA256SUMS")


def _read_checksums():
    sums = {}
    with open(CHECKSUM_FILE, "r") as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2:
                digest, name = parts
                sums[name.lstrip("*")] = digest.lower()
    return sums


def _load_verified(filename, checksums):
    path = os.path.join(SAVED_DIR, filename)
    with open(path, "rb") as f:
        actual = hashlib.sha256(f.read()).hexdigest()
    if checksums.get(filename) != actual:
        raise RuntimeError(
            f"Checksum mismatch for {filename}: refusing to unpickle it. "
            "Retrain with models/train.py to regenerate the models and SHA256SUMS."
        )
    return joblib.load(path)


print("[*] Loading models...")
_CHECKSUMS = _read_checksums()
MODELS = {
    "logistic_regression": _load_verified("logistic_regression.pkl", _CHECKSUMS),
    "decision_tree":       _load_verified("decision_tree.pkl", _CHECKSUMS),
    "random_forest":       _load_verified("random_forest.pkl", _CHECKSUMS),
}
SCALER = _load_verified("scaler.pkl", _CHECKSUMS)
print("[+] All models loaded and verified.")

# Thread-safe recent predictions log
recent_predictions = []
_predictions_lock  = threading.Lock()


# ─────────────────────────────────────────────
# HELPER: Validate and coerce a single feature value
# Returns (coerced_value, error_string_or_None)
# ─────────────────────────────────────────────
def _validate_feature(name, raw_value):
    lo, hi, expected_type = FEATURE_SPECS[name]
    try:
        value = expected_type(raw_value)
    except (TypeError, ValueError):
        return None, f"'{name}' must be {expected_type.__name__}, got {type(raw_value).__name__}"

    if not (lo <= value <= hi):
        return None, f"'{name}' value {value} is out of range [{lo}, {hi}]"

    return value, None


def validate_input(data):
    """
    Validates all features in the incoming JSON dict.
    Returns (feature_vector_list, errors_list).
    feature_vector_list is in FEATURES order.
    """
    errors  = []
    vector  = []

    missing = [f for f in FEATURES if f not in data]
    if missing:
        return None, [f"Missing features: {missing}"]

    for name in FEATURES:
        value, err = _validate_feature(name, data[name])
        if err:
            errors.append(err)
        else:
            vector.append(value)

    return (vector if not errors else None), errors


# ─────────────────────────────────────────────
# SECURITY HEADERS
# The dashboard is served by this same app, so no CORS headers are needed.
# Without them, other websites open in the user's browser cannot read API
# responses, and cannot send JSON to /api/predict (a cross-origin JSON POST
# needs a CORS preflight, which this server never approves).
# ─────────────────────────────────────────────
@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"]        = "DENY"
    response.headers["Referrer-Policy"]        = "no-referrer"
    return response


# ─────────────────────────────────────────────
# ROUTE: Dashboard
# ─────────────────────────────────────────────
@app.route("/")
def index():
    html_path = os.path.join(DASH_DIR, "index.html")
    if os.path.exists(html_path):
        with open(html_path, "r", encoding="utf-8") as f:
            return f.read()
    return "<h1>Dashboard not found. Run Phase 6 first.</h1>", 404


# ─────────────────────────────────────────────
# ROUTE: Predict
# POST /api/predict
# ─────────────────────────────────────────────
@app.route("/api/predict", methods=["POST"])
def predict():
    # Parsed outside the try below so Flask's own 413 (body over
    # MAX_CONTENT_LENGTH) is returned as-is instead of becoming a 500.
    # Only application/json is accepted (get_json returns None otherwise),
    # which also blocks cross-site "simple" text/plain form posts.
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object "
                                 "sent with Content-Type: application/json"}), 400

    try:
        feature_list, errors = validate_input(data)
        if errors:
            return jsonify({"error": "Validation failed", "details": errors}), 400

        feature_vector        = np.array([feature_list])
        feature_vector_scaled = SCALER.transform(feature_vector)

        results = {}
        votes   = []

        for model_name, model in MODELS.items():
            pred       = int(model.predict(feature_vector_scaled)[0])
            proba      = model.predict_proba(feature_vector_scaled)[0]
            confidence = round(float(max(proba)) * 100, 1)

            results[model_name] = {
                "prediction": pred,
                "label":      "Honeypot" if pred == 1 else "Legitimate",
                "confidence": confidence,
                "prob_legit": round(float(proba[0]) * 100, 1),
                "prob_honey": round(float(proba[1]) * 100, 1),
            }
            votes.append(pred)

        final_pred  = 1 if sum(votes) >= 2 else 0
        final_label = "Honeypot" if final_pred == 1 else "Legitimate"
        timestamp   = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        response = {
            "final_prediction": final_pred,
            "final_label":      final_label,
            "models":           results,
            "timestamp":        timestamp,
        }

        log_entry = {
            "time":       timestamp,
            "result":     final_label,
            "confidence": results["random_forest"]["confidence"],
            "features":   {f: feature_list[i] for i, f in enumerate(FEATURES)},
        }

        with _predictions_lock:
            recent_predictions.append(log_entry)
            if len(recent_predictions) > 50:
                recent_predictions.pop(0)

        logging.info(f"PREDICT | {final_label} | "
                     f"RF_conf={results['random_forest']['confidence']}%")

        return jsonify(response), 200

    except Exception:
        # Full details go to the server log only; the client gets a generic message.
        logging.exception("Prediction error")
        return jsonify({"error": "Internal error while running the models"}), 500


# ─────────────────────────────────────────────
# ROUTE: Model metrics
# GET /api/metrics
# ─────────────────────────────────────────────
@app.route("/api/metrics", methods=["GET"])
def metrics():
    metrics_path = os.path.join(SAVED_DIR, "metrics.json")
    if not os.path.exists(metrics_path):
        return jsonify({"error": "metrics.json not found. Run train.py first."}), 404
    with open(metrics_path, "r") as f:
        data = json.load(f)
    return jsonify(data), 200


# ─────────────────────────────────────────────
# ROUTE: Recent logs
# GET /api/logs
# ─────────────────────────────────────────────
@app.route("/api/logs", methods=["GET"])
def logs():
    with _predictions_lock:
        return jsonify(list(recent_predictions)), 200


# ─────────────────────────────────────────────
# ROUTE: Serve chart images
# GET /api/chart/<chart_name>
# Only whitelisted chart names are served.
# ─────────────────────────────────────────────
@app.route("/api/chart/<chart_name>", methods=["GET"])
def chart(chart_name):
    # Whitelist check — prevents path traversal
    if chart_name not in VALID_CHARTS:
        return jsonify({
            "error": f"Unknown chart '{chart_name}'. "
                     f"Valid options: {sorted(VALID_CHARTS)}"
        }), 404

    chart_path = os.path.join(SAVED_DIR, f"{chart_name}.png")
    if not os.path.exists(chart_path):
        return jsonify({"error": f"{chart_name}.png not found. "
                                 f"Run train.py to generate it."}), 404

    return send_file(chart_path, mimetype="image/png")


# ─────────────────────────────────────────────
# ROUTE: Health check
# GET /api/health
# ─────────────────────────────────────────────
@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "models": list(MODELS.keys()),
        "time":   datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }), 200


# ─────────────────────────────────────────────
# ROUTE: Demo
# GET /api/demo
# ─────────────────────────────────────────────
@app.route("/api/demo", methods=["GET"])
def demo():
    honeypot_sample = {
        "duration": 52.0, "src_port": 55234, "dst_port": 2222,
        "packet_count": 85, "byte_count": 5200, "failed_logins": 14,
        "unique_commands": 20, "response_time_avg": 115.0,
        "connection_rate": 9.0, "protocol_anomaly": 1,
        "banner_length": 220, "geo_distance": 8500.0,
        "session_entropy": 2.4, "port_scan_detected": 1,
    }
    legit_sample = {
        "duration": 10.0, "src_port": 49200, "dst_port": 22,
        "packet_count": 20, "byte_count": 900, "failed_logins": 0,
        "unique_commands": 3, "response_time_avg": 40.0,
        "connection_rate": 1.2, "protocol_anomaly": 0,
        "banner_length": 155, "geo_distance": 800.0,
        "session_entropy": 4.5, "port_scan_detected": 0,
    }

    results = {}
    for label, sample in [("honeypot_sample", honeypot_sample),
                           ("legit_sample",    legit_sample)]:
        fv    = np.array([[sample[f] for f in FEATURES]])
        fv_s  = SCALER.transform(fv)
        rf    = MODELS["random_forest"]
        pred  = int(rf.predict(fv_s)[0])
        proba = rf.predict_proba(fv_s)[0]
        results[label] = {
            "prediction": "Honeypot" if pred == 1 else "Legitimate",
            "confidence": round(float(max(proba)) * 100, 1),
        }

    return jsonify(results), 200


# ─────────────────────────────────────────────
# START SERVER
# ─────────────────────────────────────────────
if __name__ == "__main__":
    base = f"http://{HOST}:{PORT}"
    print("\n" + "="*50)
    print("  HoneyShield API — Starting...")
    print(f"  Dashboard : {base}")
    print(f"  Health    : {base}/api/health")
    print(f"  Demo      : {base}/api/demo")
    if HOST not in ("127.0.0.1", "localhost", "::1"):
        print("  WARNING   : listening beyond loopback with no authentication.")
    print("="*50 + "\n")
    app.run(host=HOST, port=PORT, debug=False)
