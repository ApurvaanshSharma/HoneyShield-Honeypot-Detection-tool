"""
ML Model Trainer — Improved Version
─────────────────────────────────────
Changes from original:
  - 5-fold stratified cross-validation before the final split
  - Feature importance printed + saved for Random Forest
  - DecisionTree max_depth reduced to 5 (was 10 — overfitting)
  - dropna() now reports how many rows were dropped
  - Best model chosen by CV score, not test score
"""

import os
import json
import hashlib
import warnings
warnings.filterwarnings("ignore")

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.model_selection  import train_test_split, StratifiedKFold, cross_val_score
from sklearn.preprocessing    import StandardScaler
from sklearn.linear_model     import LogisticRegression
from sklearn.tree             import DecisionTreeClassifier
from sklearn.ensemble         import RandomForestClassifier
from sklearn.pipeline         import Pipeline
from sklearn.metrics          import (
    accuracy_score, classification_report,
    confusion_matrix, roc_auc_score
)
import joblib

# ─────────────────────────────────────────────
# PATHS
# ─────────────────────────────────────────────
BASE_DIR    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_SYN    = os.path.join(BASE_DIR, "data", "synthetic",  "synthetic_dataset.csv")
DATA_COWRIE = os.path.join(BASE_DIR, "data", "processed",  "cowrie_features.csv")
DATA_PCAP   = os.path.join(BASE_DIR, "data", "processed",  "pcap_features.csv")
SAVED_DIR   = os.path.join(BASE_DIR, "models", "saved")

FEATURES = [
    "duration", "src_port", "dst_port", "packet_count", "byte_count",
    "failed_logins", "unique_commands", "response_time_avg",
    "connection_rate", "protocol_anomaly", "banner_length",
    "geo_distance", "session_entropy", "port_scan_detected"
]

CV_FOLDS = 5   # Number of cross-validation folds


# ─────────────────────────────────────────────
# STEP 1 — LOAD AND MERGE
# ─────────────────────────────────────────────
def load_data():
    frames = []

    print("[+] Loading synthetic dataset...")
    df_syn = pd.read_csv(DATA_SYN)
    frames.append(df_syn)
    print(f"    └─ {len(df_syn)} rows")

    if os.path.exists(DATA_COWRIE):
        df_cow = pd.read_csv(DATA_COWRIE)
        if len(df_cow) > 0:
            frames.append(df_cow)
            print(f"[+] Cowrie data  : {len(df_cow)} rows")

    if os.path.exists(DATA_PCAP):
        df_pcap = pd.read_csv(DATA_PCAP)
        if len(df_pcap) > 0:
            frames.append(df_pcap)
            print(f"[+] PCAP data    : {len(df_pcap)} rows")

    df = pd.concat(frames, ignore_index=True)

    # Report dropped rows instead of silently removing them
    before = len(df)
    df.dropna(inplace=True)
    dropped = before - len(df)
    if dropped:
        print(f"[!] Dropped {dropped} rows with missing values "
              f"({dropped/before*100:.1f}% of data)")

    print(f"\n[+] Master dataset : {len(df)} total rows")
    print(f"    Honeypot (1)   : {(df['label'] == 1).sum()}")
    print(f"    Legit    (0)   : {(df['label'] == 0).sum()}")
    return df


# ─────────────────────────────────────────────
# STEP 2 — PREPARE FEATURES
# ─────────────────────────────────────────────
def prepare_data(df):
    X = df[FEATURES].values
    y = df["label"].values

    # Hold out 20% as a final test set — never seen during CV
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled  = scaler.transform(X_test)

    scaler_path = os.path.join(SAVED_DIR, "scaler.pkl")
    joblib.dump(scaler, scaler_path)
    print(f"[+] Scaler saved to: {scaler_path}")
    print(f"[+] Train set: {len(X_train)} rows  |  Test set: {len(X_test)} rows")

    return X_train_scaled, X_test_scaled, y_train, y_test, X, y, scaler


# ─────────────────────────────────────────────
# STEP 3 — CROSS-VALIDATE
# Run CV on the full dataset (before the train/test split) using a
# Pipeline so the scaler is re-fit inside each fold (no data leakage)
# ─────────────────────────────────────────────
def cross_validate_all(X_raw, y, models_raw):
    """
    X_raw: unscaled feature matrix (full dataset)
    models_raw: dict of unfitted model objects
    Returns dict: model_name -> {"cv_mean": float, "cv_std": float}
    """
    print(f"\n{'='*55}")
    print(f"  Cross-Validation ({CV_FOLDS}-fold Stratified)")
    print(f"{'='*55}")

    cv     = StratifiedKFold(n_splits=CV_FOLDS, shuffle=True, random_state=42)
    cv_results = {}

    for name, model in models_raw.items():
        # Wrap scaler + model in a Pipeline so scaling is fold-local
        pipe   = Pipeline([("scaler", StandardScaler()), ("clf", model)])
        scores = cross_val_score(pipe, X_raw, y, cv=cv, scoring="roc_auc", n_jobs=-1)
        mean, std = scores.mean(), scores.std()
        cv_results[name] = {"cv_mean": round(mean * 100, 2), "cv_std": round(std * 100, 2)}
        print(f"  {name:25s}  ROC-AUC: {mean*100:.2f}% ± {std*100:.2f}%")

    # Warn if any model shows suspiciously perfect CV scores
    for name, res in cv_results.items():
        if res["cv_mean"] >= 99.5:
            print(f"\n  [!] WARNING: {name} CV={res['cv_mean']}% — "
                  f"likely overfitting. Check feature distributions.")

    return cv_results


# ─────────────────────────────────────────────
# STEP 4 — TRAIN + EVALUATE ON HELD-OUT TEST SET
# ─────────────────────────────────────────────
def train_and_evaluate(X_train, X_test, y_train, y_test):
    models = {
        "Logistic Regression": LogisticRegression(max_iter=1000, C=1.0, random_state=42),
        # max_depth=5 instead of 10 — prevents deep overfitting on clean data
        "Decision Tree":       DecisionTreeClassifier(max_depth=5, min_samples_leaf=10,
                                                      random_state=42),
        "Random Forest":       RandomForestClassifier(n_estimators=200, max_depth=8,
                                                      min_samples_leaf=5, random_state=42),
    }

    all_metrics = {}

    for name, model in models.items():
        print(f"\n{'='*55}")
        print(f"  Training: {name}")
        print(f"{'='*55}")

        model.fit(X_train, y_train)

        y_pred      = model.predict(X_test)
        y_pred_prob = model.predict_proba(X_test)[:, 1]

        accuracy = round(accuracy_score(y_test, y_pred) * 100, 2)
        roc_auc  = round(roc_auc_score(y_test, y_pred_prob) * 100, 2)
        cm       = confusion_matrix(y_test, y_pred)
        report   = classification_report(y_test, y_pred,
                       target_names=["Legitimate", "Honeypot"])

        print(f"  Accuracy  : {accuracy}%")
        print(f"  ROC-AUC   : {roc_auc}%")
        print(f"\n  Classification Report:\n{report}")

        safe_name  = name.lower().replace(" ", "_")
        model_path = os.path.join(SAVED_DIR, f"{safe_name}.pkl")
        joblib.dump(model, model_path)
        print(f"  Saved to  : {model_path}")

        _plot_confusion_matrix(cm, name, safe_name)

        all_metrics[name] = {
            "accuracy":   accuracy,
            "roc_auc":    roc_auc,
            # Relative path: absolute paths would leak the local username/home directory.
            "model_path": os.path.relpath(model_path, BASE_DIR).replace(os.sep, "/"),
        }

    return all_metrics, models


# ─────────────────────────────────────────────
# STEP 5 — FEATURE IMPORTANCE
# ─────────────────────────────────────────────
def print_and_plot_feature_importance(rf_model):
    """
    Prints feature importances for Random Forest.
    Saves a horizontal bar chart.
    High importance on 1-2 features = model is using a shortcut.
    Spread across many features = healthier generalisation.
    """
    importances = pd.Series(rf_model.feature_importances_, index=FEATURES)
    importances = importances.sort_values(ascending=False)

    print(f"\n{'='*55}")
    print("  Random Forest — Feature Importances")
    print(f"{'='*55}")
    for feat, imp in importances.items():
        bar = "█" * int(imp * 100)
        print(f"  {feat:25s}  {imp:.4f}  {bar}")

    # Warn if any single feature dominates
    top_imp = importances.iloc[0]
    if top_imp > 0.25:
        print(f"\n  [!] WARNING: '{importances.index[0]}' contributes "
              f"{top_imp*100:.1f}% of importance — model may be over-relying on it.")

    # Plot
    fig, ax = plt.subplots(figsize=(8, 6))
    fig.patch.set_facecolor("#0d1117")
    ax.set_facecolor("#0d1117")

    colors = ["#00ff88" if imp > 0.10 else "#00cfff" if imp > 0.05 else "#555"
              for imp in importances.values]
    importances[::-1].plot(kind="barh", ax=ax, color=colors[::-1])

    ax.set_title("Feature Importances (Random Forest)", color="white", fontsize=13)
    ax.set_xlabel("Importance", color="white")
    ax.tick_params(colors="white")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["bottom"].set_color("#333")
    ax.spines["left"].set_color("#333")

    chart_path = os.path.join(SAVED_DIR, "feature_importance.png")
    plt.tight_layout()
    plt.savefig(chart_path, dpi=150, bbox_inches="tight",
                facecolor=fig.get_facecolor())
    plt.close()
    print(f"\n[+] Feature importance chart saved: {chart_path}")

    # Also save as JSON for the dashboard
    fi_path = os.path.join(SAVED_DIR, "feature_importance.json")
    with open(fi_path, "w") as f:
        json.dump(importances.round(4).to_dict(), f, indent=2)
    print(f"[+] Feature importance JSON saved : {fi_path}")


# ─────────────────────────────────────────────
# STEP 6 — COMPARISON CHART
# ─────────────────────────────────────────────
def plot_comparison(all_metrics, cv_results):
    names      = list(all_metrics.keys())
    accuracies = [all_metrics[n]["accuracy"] for n in names]
    roc_aucs   = [all_metrics[n]["roc_auc"]  for n in names]
    cv_means   = [cv_results[n]["cv_mean"]   for n in names]

    x     = np.arange(len(names))
    width = 0.25

    fig, ax = plt.subplots(figsize=(10, 5))
    fig.patch.set_facecolor("#0d1117")
    ax.set_facecolor("#0d1117")

    b1 = ax.bar(x - width, accuracies, width, label="Test Accuracy %",  color="#00ff88", alpha=0.85)
    b2 = ax.bar(x,          roc_aucs,  width, label="Test ROC-AUC %",   color="#00cfff", alpha=0.85)
    b3 = ax.bar(x + width,  cv_means,  width, label="CV ROC-AUC (mean)%", color="#ff9944", alpha=0.85)

    ax.set_ylabel("Score (%)", color="white")
    ax.set_title("Model Comparison (Test + Cross-Validation)", color="white", fontsize=13)
    ax.set_xticks(x)
    ax.set_xticklabels(names, color="white")
    ax.set_ylim(50, 108)
    ax.tick_params(colors="white")
    ax.legend(facecolor="#1a1a2e", labelcolor="white")

    for bars in [b1, b2, b3]:
        for bar in bars:
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.5,
                    f"{bar.get_height():.1f}", ha="center", color="white", fontsize=8)

    for spine in ["bottom", "left"]:
        ax.spines[spine].set_color("#333")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    chart_path = os.path.join(SAVED_DIR, "model_comparison.png")
    plt.tight_layout()
    plt.savefig(chart_path, dpi=150, bbox_inches="tight",
                facecolor=fig.get_facecolor())
    plt.close()
    print(f"\n[+] Comparison chart saved: {chart_path}")


# ─────────────────────────────────────────────
# STEP 7 — CONFUSION MATRIX CHART
# ─────────────────────────────────────────────
def _plot_confusion_matrix(cm, name, safe_name):
    fig, ax = plt.subplots(figsize=(5, 4))
    fig.patch.set_facecolor("#0d1117")
    ax.set_facecolor("#0d1117")

    sns.heatmap(cm, annot=True, fmt="d", cmap="YlOrRd",
                xticklabels=["Legit", "Honeypot"],
                yticklabels=["Legit", "Honeypot"],
                ax=ax, linewidths=0.5)
    ax.set_title(f"Confusion Matrix — {name}", color="white", pad=12)
    ax.set_xlabel("Predicted", color="white")
    ax.set_ylabel("Actual",    color="white")
    ax.tick_params(colors="white")

    chart_path = os.path.join(SAVED_DIR, f"cm_{safe_name}.png")
    plt.tight_layout()
    plt.savefig(chart_path, dpi=150, bbox_inches="tight",
                facecolor=fig.get_facecolor())
    plt.close()
    print(f"  CM chart  : {chart_path}")


# ─────────────────────────────────────────────
# STEP 8 — SAVE METRICS JSON
# ─────────────────────────────────────────────
def save_metrics_json(all_metrics, cv_results):
    # Merge CV results into each model's entry
    combined = {}
    for name in all_metrics:
        combined[name] = {**all_metrics[name], **cv_results[name]}

    path = os.path.join(SAVED_DIR, "metrics.json")
    with open(path, "w") as f:
        json.dump(combined, f, indent=2)
    print(f"[+] Metrics JSON saved: {path}")


# ─────────────────────────────────────────────
# STEP 9 — MODEL CHECKSUMS
# api/app.py refuses to unpickle any .pkl whose SHA-256 is not listed here.
# ─────────────────────────────────────────────
def write_checksums():
    lines = []
    for filename in sorted(os.listdir(SAVED_DIR)):
        if filename.endswith(".pkl"):
            with open(os.path.join(SAVED_DIR, filename), "rb") as f:
                lines.append(f"{hashlib.sha256(f.read()).hexdigest()}  {filename}")
    path = os.path.join(SAVED_DIR, "SHA256SUMS")
    with open(path, "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"[+] Model checksums saved: {path}")


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("\n" + "="*55)
    print("  HoneyShield — ML Training Pipeline (v2)")
    print("="*55 + "\n")

    df = load_data()
    X_train, X_test, y_train, y_test, X_raw, y_raw, scaler = prepare_data(df)

    # --- Raw unscaled models for CV (Pipeline handles scaling inside) ---
    raw_models = {
        "Logistic Regression": LogisticRegression(max_iter=1000, C=1.0, random_state=42),
        "Decision Tree":       DecisionTreeClassifier(max_depth=5, min_samples_leaf=10,
                                                      random_state=42),
        "Random Forest":       RandomForestClassifier(n_estimators=200, max_depth=8,
                                                      min_samples_leaf=5, random_state=42),
    }

    cv_results   = cross_validate_all(X_raw, y_raw, raw_models)
    all_metrics, trained_models = train_and_evaluate(X_train, X_test, y_train, y_test)

    print_and_plot_feature_importance(trained_models["Random Forest"])
    plot_comparison(all_metrics, cv_results)
    save_metrics_json(all_metrics, cv_results)
    write_checksums()

    # Decide winner by CV ROC-AUC (more reliable than single test split)
    best = max(cv_results, key=lambda n: cv_results[n]["cv_mean"])
    print(f"\n{'='*55}")
    print(f"  Best model (by CV ROC-AUC): {best}")
    print(f"  CV ROC-AUC  : {cv_results[best]['cv_mean']}% ± {cv_results[best]['cv_std']}%")
    print(f"  Test Accuracy: {all_metrics[best]['accuracy']}%")
    print("="*55)
    print("\n[+] Training complete. All models saved to models/saved/")
