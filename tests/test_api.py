"""
API tests for HoneyShield. Run from the repo root:  python -m pytest tests/
Uses Flask's test client against the committed models in models/saved/.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "api"))
import app as hs  # noqa: E402

HONEYPOT_SAMPLE = {
    "duration": 52.0, "src_port": 55234, "dst_port": 2222,
    "packet_count": 85, "byte_count": 5200, "failed_logins": 14,
    "unique_commands": 20, "response_time_avg": 115.0,
    "connection_rate": 9.0, "protocol_anomaly": 1,
    "banner_length": 220, "geo_distance": 8500.0,
    "session_entropy": 2.4, "port_scan_detected": 1,
}


@pytest.fixture
def client():
    hs.app.config["TESTING"] = True
    with hs.app.test_client() as c:
        yield c


# ── Functionality ──────────────────────────────────────────────

def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.get_json()["status"] == "online"


def test_predict_valid_sample(client):
    r = client.post("/api/predict", json=HONEYPOT_SAMPLE)
    assert r.status_code == 200
    body = r.get_json()
    assert body["final_label"] in ("Honeypot", "Legitimate")
    assert set(body["models"]) == {"logistic_regression", "decision_tree", "random_forest"}


def test_predict_is_logged_in_recent_predictions(client):
    client.post("/api/predict", json=HONEYPOT_SAMPLE)
    logs = client.get("/api/logs").get_json()
    assert logs and logs[-1]["features"]["dst_port"] == 2222


def test_metrics_have_relative_paths(client):
    data = client.get("/api/metrics").get_json()
    for entry in data.values():
        assert not os.path.isabs(entry["model_path"])
        assert entry["model_path"].startswith("models/saved/")


# ── Input validation ───────────────────────────────────────────

def test_missing_feature_rejected(client):
    sample = dict(HONEYPOT_SAMPLE)
    del sample["duration"]
    assert client.post("/api/predict", json=sample).status_code == 400


@pytest.mark.parametrize("field,value", [
    ("src_port", 70000), ("packet_count", 0), ("duration", -1),
    ("session_entropy", float("inf")), ("failed_logins", "many"),
])
def test_out_of_range_or_wrong_type_rejected(client, field, value):
    sample = dict(HONEYPOT_SAMPLE, **{field: value})
    assert client.post("/api/predict", json=sample).status_code == 400


def test_non_object_json_rejected(client):
    assert client.post("/api/predict", json=[1, 2, 3]).status_code == 400


def test_text_plain_rejected(client):
    """Cross-site 'simple' requests use text/plain; the API must not process them."""
    import json
    r = client.post("/api/predict", data=json.dumps(HONEYPOT_SAMPLE),
                    content_type="text/plain")
    assert r.status_code == 400


def test_oversized_body_rejected(client):
    r = client.post("/api/predict", data="x" * 20000, content_type="application/json")
    assert r.status_code == 413


def test_chart_path_traversal_blocked(client):
    assert client.get("/api/chart/..%2f..%2fapi%2fapp").status_code == 404
    assert client.get("/api/chart/metrics").status_code == 404


# ── Headers / exposure ─────────────────────────────────────────

def test_no_cors_and_security_headers(client):
    r = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "Access-Control-Allow-Origin" not in r.headers
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"


def test_options_preflight_not_approved(client):
    r = client.open("/api/predict", method="OPTIONS",
                    headers={"Origin": "https://evil.example",
                             "Access-Control-Request-Method": "POST"})
    assert "Access-Control-Allow-Origin" not in r.headers


def test_default_bind_is_loopback():
    if "HS_HOST" not in os.environ:
        assert hs.HOST == "127.0.0.1"


def test_internal_errors_are_generic(client, monkeypatch):
    class Broken:
        def transform(self, _):
            raise ValueError("secret internal detail")
    monkeypatch.setattr(hs, "SCALER", Broken())
    r = client.post("/api/predict", json=HONEYPOT_SAMPLE)
    assert r.status_code == 500
    assert "secret internal detail" not in r.get_data(as_text=True)


# ── Model integrity ────────────────────────────────────────────

def test_committed_models_match_checksums():
    sums = hs._read_checksums()
    assert set(sums) == {"decision_tree.pkl", "logistic_regression.pkl",
                         "random_forest.pkl", "scaler.pkl"}
    for name in sums:
        hs._load_verified(name, sums)  # raises on mismatch


def test_tampered_model_refused():
    sums = hs._read_checksums()
    sums["scaler.pkl"] = "0" * 64
    with pytest.raises(RuntimeError, match="Checksum mismatch"):
        hs._load_verified("scaler.pkl", sums)


def test_unlisted_model_refused():
    with pytest.raises(RuntimeError):
        hs._load_verified("scaler.pkl", {})
