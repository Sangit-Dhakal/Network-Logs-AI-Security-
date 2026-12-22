#!/usr/bin/env python3
"""
Generate SYNTHETIC sample data to test the pipeline.

IMPORTANT: every number this script produces is invented. The output
exists only so you can check that train_model.py runs before you have
collected real lab logs. Never present these numbers as your results
-- not in the report, not on GitHub, not on your CV. Your real
results come from parse_logs.py run on your own lab logs.

Usage (from the project top folder):
    python src/generate_sample_data.py
    python src/generate_sample_data.py --output data/sample_features.csv
"""

import argparse
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path


def make_normal_window(rng):
    """One invented minute of ordinary activity."""
    return {
        "src_ip": rng.choice(["192.168.56.1", "192.168.56.10"]),
        "connection_count": rng.randint(2, 12),
        "unique_dst_ports": rng.randint(1, 4),
        "failed_logins": rng.choice([0, 0, 0, 0, 1]),  # rare typo
        "successful_logins": rng.randint(0, 2),
        "total_bytes": rng.randint(800, 60000),
        "label": "normal",
    }


def make_scan_window(rng):
    """One invented minute of an Nmap-style port scan."""
    ports = rng.randint(60, 300)
    return {
        "src_ip": "192.168.56.10",
        "connection_count": ports + rng.randint(0, 40),
        "unique_dst_ports": ports,
        "failed_logins": 0,
        "successful_logins": 0,
        "total_bytes": rng.randint(8000, 40000),
        "label": "attack",
    }


def make_bruteforce_window(rng):
    """One invented minute of repeated failed SSH logins."""
    failed = rng.randint(15, 45)
    return {
        "src_ip": "192.168.56.10",
        "connection_count": failed * rng.randint(4, 8),
        "unique_dst_ports": 1,  # SSH port only
        "failed_logins": failed,
        "successful_logins": 0,
        "total_bytes": rng.randint(20000, 90000),
        "label": "attack",
    }


def main():
    parser = argparse.ArgumentParser(
        description="Create synthetic demo feature data (pipeline test only)."
    )
    parser.add_argument(
        "--output",
        default="data/sample_features.csv",
        help="Where to write the CSV (default: data/sample_features.csv)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed. Same seed = same data every run (default: 42)",
    )
    args = parser.parse_args()

    # A fixed seed makes the demo data identical on every run, so the
    # demo metrics you see while testing are reproducible.
    rng = random.Random(args.seed)

    # Build the windows: mostly normal, plus two kinds of attack.
    windows = []
    windows += [make_normal_window(rng) for _ in range(120)]
    windows += [make_scan_window(rng) for _ in range(15)]
    windows += [make_bruteforce_window(rng) for _ in range(15)]

    # Shuffle so attacks are mixed through the timeline, then give
    # each window its own consecutive minute.
    rng.shuffle(windows)
    start = datetime(2026, 12, 22, 10, 0)
    for i, window in enumerate(windows):
        window["minute"] = (start + timedelta(minutes=i)).strftime(
            "%Y-%m-%d %H:%M"
        )

    # Write the CSV with the same columns parse_logs.py produces, so
    # train_model.py cannot tell (and does not care) which source the
    # rows came from. That is the point of a pipeline test.
    fieldnames = [
        "minute", "src_ip", "connection_count", "unique_dst_ports",
        "failed_logins", "successful_logins", "total_bytes", "label",
    ]
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(windows)

    normal = sum(1 for w in windows if w["label"] == "normal")
    attack = len(windows) - normal
    print(f"Wrote {len(windows)} SYNTHETIC windows to {output_path} "
          f"({normal} normal, {attack} attack).")
    print("Reminder: this is invented demo data for testing the "
          "pipeline only -- never report it as your results.")


if __name__ == "__main__":
    main()
