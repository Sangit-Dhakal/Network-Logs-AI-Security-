#!/usr/bin/env python3
"""
Train an Isolation Forest on normal windows and compare it with
simple hand-written rules.

The model learns what normal minutes look like and flags minutes
that stand apart from them (see docs/04-features-and-model.md).
Both the model and the rules are then scored against your labels:
precision, recall, F1, and the false-positive count.

Usage (from the project top folder):
    python src/train_model.py --input data/sample_features.csv
    python src/train_model.py --input data/features.csv

Outputs: results/metrics.txt, results/anomaly_scores.png,
and results/anomaly_scores.svg
"""

import argparse
import sys
from pathlib import Path

# The five numeric columns the model uses. minute/src_ip/label are
# for humans and for scoring, not inputs to the model.
FEATURES = [
    "connection_count", "unique_dst_ports", "failed_logins",
    "successful_logins", "total_bytes",
]

# Rule baseline: what an analyst might write by hand.
RULE_MAX_PORTS = 20        # alert if more than this many ports/minute
RULE_MAX_FAILED = 10       # alert if more than this many failed logins


def load_data(path):
    """Load the feature CSV and check it is labelled and complete."""
    try:
        import pandas as pd
    except ImportError:
        print("Error: pandas is not installed. Run:\n"
              "  pip install -r requirements.txt", file=sys.stderr)
        sys.exit(1)

    if not Path(path).exists():
        print(f"Error: input file not found: {path}", file=sys.stderr)
        sys.exit(1)

    df = pd.read_csv(path)
    missing = [c for c in FEATURES + ["label"] if c not in df.columns]
    if missing:
        print(f"Error: {path} is missing columns: {missing}",
              file=sys.stderr)
        sys.exit(1)

    # Labels must be exactly "normal" or "attack" on every row.
    df["label"] = df["label"].astype(str).str.strip().str.lower()
    unlabelled = df[~df["label"].isin(["normal", "attack"])]
    if len(unlabelled):
        print(f"Error: {len(unlabelled)} row(s) have no usable label. "
              "Fill the label column with 'normal' or 'attack' for "
              "every row, using your lab notebook times.",
              file=sys.stderr)
        sys.exit(1)

    for column in FEATURES:
        df[column] = pd.to_numeric(df[column], errors="coerce").fillna(0)

    counts = df["label"].value_counts().to_dict()
    if counts.get("normal", 0) < 5 or counts.get("attack", 0) < 1:
        print(f"Error: need at least 5 normal and 1 attack window; "
              f"found {counts}. Generate more lab traffic first.",
              file=sys.stderr)
        sys.exit(1)
    return df


def score_predictions(y_true, y_pred):
    """Precision, recall, F1, and raw counts for one detector.

    y_true / y_pred are lists of 1 (attack) and 0 (normal).
    Counts are reported alongside rates because, on a small lab
    dataset, "9 of 10 attacks, 2 false positives" says more than a
    percentage alone.
    """
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) else 0.0)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1}


def rule_predictions(df):
    """The hand-written baseline: too many ports OR too many failures."""
    alert = ((df["unique_dst_ports"] > RULE_MAX_PORTS)
             | (df["failed_logins"] > RULE_MAX_FAILED))
    return alert.astype(int).tolist()


def main():
    parser = argparse.ArgumentParser(
        description="Train Isolation Forest and compare with rules."
    )
    parser.add_argument(
        "--input", default="data/features.csv",
        help="Labelled feature CSV (default: data/features.csv). "
             "Use data/sample_features.csv to test the pipeline.",
    )
    parser.add_argument(
        "--results-dir", default="results",
        help="Folder for metrics.txt and the chart (default: results)",
    )
    parser.add_argument(
        "--contamination", type=float, default=0.05,
        help="Rough share of minutes you expect to be unusual, used "
             "to set the flagging threshold (default: 0.05, i.e. "
             "about 5%%). Choose it before looking at test results; "
             "tuning it until the test numbers look best would "
             "make the evaluation dishonest.",
    )
    args = parser.parse_args()
    if not 0 < args.contamination <= 0.5:
        parser.error("--contamination must be above 0 and at most 0.5")

    try:
        from sklearn.ensemble import IsolationForest
        from sklearn.model_selection import train_test_split
    except ImportError:
        print("Error: scikit-learn is not installed. Run:\n"
              "  pip install -r requirements.txt", file=sys.stderr)
        sys.exit(1)

    df = load_data(args.input)
    is_sample = "sample" in Path(args.input).name.lower()
    y_all = (df["label"] == "attack").astype(int)

    # --- Split into train/test when the dataset is big enough -----
    # Training and testing on the same windows flatters the model.
    # With at least 30 windows and 5 of each class, hold back 30%
    # as a test set. Otherwise evaluate on everything and say so.
    counts = df["label"].value_counts().to_dict()
    if len(df) >= 30 and min(counts.values()) >= 5:
        train_df, test_df = train_test_split(
            df, test_size=0.3, random_state=42, stratify=df["label"])
        mode = (f"held-out test set ({len(test_df)} of {len(df)} "
                "windows; model trained on normal windows from the "
                "remaining data)")
    else:
        train_df, test_df = df, df
        mode = ("SMALL DATASET: evaluated on the same windows used "
                "for training, so these numbers are optimistic. "
                "Collect more lab traffic for a fairer test.")


    # --- Train on normal windows only ------------------------------
    # The model never sees attack examples in training. It learns
    # "normal" and flags departures from it. random_state is fixed
    # so every run gives the same result and your report numbers
    # stay reproducible. contamination tells the model roughly what
    # share of minutes to treat as unusual when it sets its flagging
    # threshold; the default 0.05 means about 5%. (The library
    # default, "auto", assumes the training data already contains
    # outliers. Ours is normal-only, so "auto" would flag far too
    # many ordinary minutes.)
    normal_train = train_df[train_df["label"] == "normal"]
    model = IsolationForest(n_estimators=200,
                            contamination=args.contamination,
                            random_state=42)
    model.fit(normal_train[FEATURES])

    # predict() returns -1 for anomaly, +1 for normal. Convert to
    # 1 = flagged as attack, 0 = treated as normal.
    model_pred = [1 if p == -1 else 0
                  for p in model.predict(test_df[FEATURES])]
    # Anomaly score for the chart: higher means more unusual.
    # decision_function is positive for normal, negative for
    # anomalies, so flip the sign; the flag threshold sits at 0.
    scores = -model.decision_function(test_df[FEATURES])

    y_test = (test_df["label"] == "attack").astype(int).tolist()
    model_metrics = score_predictions(y_test, model_pred)
    rule_metrics = score_predictions(y_test, rule_predictions(test_df))

    # --- Build the report text (printed and saved) -----------------
    lines = []
    lines.append("Network logs anomaly detection -- results")
    lines.append(f"Input file: {args.input}")
    if is_sample:
        lines.append("*** SYNTHETIC SAMPLE DATA: pipeline test only. "
                     "These are NOT real results. ***")
    lines.append(f"Windows: {len(df)} total "
                 f"({counts.get('normal', 0)} normal, "
                 f"{counts.get('attack', 0)} attack)")
    lines.append(f"Evaluation: {mode}")
    lines.append(f"Model setting: contamination={args.contamination} "
                 "(expected share of unusual minutes; sets the "
                 "flagging threshold)")
    lines.append(f"Rule baseline: unique_dst_ports > {RULE_MAX_PORTS} "
                 f"or failed_logins > {RULE_MAX_FAILED} in a minute")
    lines.append("")
    header = (f"{'Detector':<22}{'Precision':>10}{'Recall':>9}"
              f"{'F1':>7}{'False pos.':>12}{'Attacks caught':>16}")
    lines.append(header)
    lines.append("-" * len(header))
    for name, m in [("Isolation Forest", model_metrics),
                    ("Rule baseline", rule_metrics)]:
        caught = f"{m['tp']} of {m['tp'] + m['fn']}"
        lines.append(
            f"{name:<22}{m['precision']:>10.2f}{m['recall']:>9.2f}"
            f"{m['f1']:>7.2f}{m['fp']:>12}{caught:>16}")
    lines.append("")
    for name, m in [("Isolation Forest", model_metrics),
                    ("Rule baseline", rule_metrics)]:
        lines.append(f"{name}: TP={m['tp']} FP={m['fp']} "
                     f"FN={m['fn']} TN={m['tn']}")
    lines.append("")
    lines.append("How to read this: precision = flagged windows that "
                 "really were attacks; recall = real attacks that "
                 "were flagged; false positives = normal windows "
                 "wrongly flagged (each one is analyst work).")
    report = "\n".join(lines)
    print(report)

    results_dir = Path(args.results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "metrics.txt").write_text(report + "\n")

    # --- Chart: anomaly score per test window ----------------------
    try:
        import matplotlib
        matplotlib.use("Agg")  # save to file; no display needed
        import matplotlib.pyplot as plt
    except ImportError:
        print("Warning: matplotlib not installed; skipping chart.",
              file=sys.stderr)
        return

    fig, ax = plt.subplots(figsize=(10, 4.5))
    for label, colour in [("normal", "tab:blue"), ("attack", "tab:red")]:
        idx = [i for i, lab in enumerate(test_df["label"])
               if lab == label]
        ax.scatter(idx, [scores[i] for i in idx], s=28,
                   label=f"True label: {label}", color=colour)
    ax.axhline(0, color="grey", linestyle="--", linewidth=1)
    ax.text(0, 0.01, "flag threshold (above = flagged)",
            fontsize=8, color="grey")
    title = "Isolation Forest anomaly scores"
    if is_sample:
        title += " (SYNTHETIC sample data -- pipeline test only)"
    ax.set_title(title)
    ax.set_xlabel("Test window (in file order)")
    ax.set_ylabel("Anomaly score (higher = more unusual)")
    ax.legend()
    fig.tight_layout()
    chart_path = results_dir / "anomaly_scores.png"
    fig.savefig(chart_path, dpi=150)
    svg_path = results_dir / "anomaly_scores.svg"
    fig.savefig(svg_path)
    print(f"\nSaved {results_dir / 'metrics.txt'}, {chart_path}, "
          f"and {svg_path}.")


if __name__ == "__main__":
    main()
