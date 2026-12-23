#!/usr/bin/env python3
"""
Turn raw lab logs into per-minute feature rows.

Inputs:
  --auth-log    A copy of the victim's SSH log (Ubuntu /var/log/auth.log,
                or Rocky /var/log/secure copied to the name auth.log).
  --tshark-csv  Optional CSV exported from a packet capture with tshark
                (see docs/03-collect-logs.md for the exact command).
                Without it, port-scan features stay at zero.

Output:
  A CSV with one row per (minute, source IP) and the five feature
  columns explained in docs/04-features-and-model.md. The label
  column is left blank for you to fill in from your lab notebook:
  write "normal" or "attack" on every row before training.

Usage (from the project top folder):
    python src/parse_logs.py --auth-log data/auth.log \
        --tshark-csv data/tshark.csv --output data/features.csv
"""

import argparse
import csv
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

# --- Patterns for SSH lines in the auth log -------------------------------
# Example line:
#   Dec 22 11:20:40 victim sshd[1234]: Failed password for fakeuser
#       from 192.168.56.10 port 51234 ssh2
# We only need three things from each line: the time, whether the
# login failed or succeeded, and the source IP address.
# Match real sshd lines only. A sudo command that greps auth.log can
# contain the words "Failed password" without being a login event.
# Syslog may also compress repeats into "message repeated N times".
FAILED_RE = re.compile(
    r"sshd\[\d+\]: (?:message repeated (\d+) times: \[ )?"
    r"Failed password for .* from (\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED_RE = re.compile(
    r"sshd\[\d+\]: Accepted password for .* from (\d+\.\d+\.\d+\.\d+)"
)

# The classic log timestamp has no year ("Dec 22 11:20:40"), so the
# year is supplied with --year. Some systems use ISO timestamps
# ("2026-12-22T11:20:40..."); both are handled below.
CLASSIC_TIME_RE = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
ISO_TIME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}):(\d{2}):(\d{2})")


def parse_log_minute(line, year):
    """Return the line's timestamp rounded down to the minute, or None."""
    match = ISO_TIME_RE.match(line)
    if match:
        text = f"{match.group(1)} {match.group(2)}:{match.group(3)}"
        return datetime.strptime(text, "%Y-%m-%d %H:%M")
    match = CLASSIC_TIME_RE.match(line)
    if match:
        text = (f"{year} {match.group(1)} {match.group(2)} "
                f"{match.group(3)}:{match.group(4)}")
        try:
            return datetime.strptime(text, "%Y %b %d %H:%M")
        except ValueError:
            return None
    return None


def empty_window():
    """A fresh counter set for one (minute, source IP) window."""
    return {
        "connection_count": 0,
        "ports": set(),          # set, so each port counts once
        "failed_logins": 0,
        "successful_logins": 0,
        "total_bytes": 0,
        "login_attempts": 0,     # fallback if there is no tshark CSV
    }


def read_auth_log(path, year, windows):
    """Count failed/accepted SSH logins into the windows dict."""
    counted = 0
    with Path(path).open(errors="replace") as f:
        for line in f:
            failed = FAILED_RE.search(line)
            accepted = ACCEPTED_RE.search(line)
            if not failed and not accepted:
                continue  # not an SSH password line; ignore it
            minute = parse_log_minute(line, year)
            if minute is None:
                continue
            if failed:
                ip = failed.group(2)
                repeats = int(failed.group(1) or 0)
                count = repeats if repeats else 1
            else:
                ip = accepted.group(1)
                count = 1
            window = windows[(minute, ip)]
            if failed:
                window["failed_logins"] += count
            else:
                window["successful_logins"] += count
            window["login_attempts"] += count
            counted += count
    return counted


def read_tshark_csv(path, windows):
    """Add connection counts, ports, and bytes from a tshark CSV.

    Expected columns (from the export command in the docs):
    frame.time_epoch, ip.src, ip.dst, tcp.dstport, udp.dstport,
    frame.len. Rows missing a time or source IP are skipped.
    """
    counted = 0
    with Path(path).open(newline="", errors="replace") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None or "ip.src" not in reader.fieldnames:
            print(f"Warning: {path} does not look like the tshark CSV "
                  "from docs/03-collect-logs.md; skipping it.",
                  file=sys.stderr)
            return 0
        for row in reader:
            try:
                epoch = float(row.get("frame.time_epoch") or "")
            except ValueError:
                continue
            ip = (row.get("ip.src") or "").strip()
            if not ip:
                continue
            # Round the packet time down to its minute. Note: this
            # uses the timezone of the machine running this script,
            # so run it in the same timezone you recorded times in.
            minute = datetime.fromtimestamp(epoch).replace(
                second=0, microsecond=0)
            window = windows[(minute, ip)]
            window["connection_count"] += 1
            # A packet uses TCP or UDP, so check both port columns.
            for column in ("tcp.dstport", "udp.dstport"):
                port = (row.get(column) or "").strip()
                if port:
                    window["ports"].add(port)
            try:
                window["total_bytes"] += int(float(row.get("frame.len") or 0))
            except ValueError:
                pass
            counted += 1
    return counted


def main():
    parser = argparse.ArgumentParser(
        description="Build per-minute feature rows from lab logs."
    )
    parser.add_argument(
        "--auth-log", required=True,
        help="Path to the copied auth log, e.g. data/auth.log",
    )
    parser.add_argument(
        "--tshark-csv", default=None,
        help="Optional tshark CSV export, e.g. data/tshark.csv. "
             "Without it, unique_dst_ports and total_bytes stay 0.",
    )
    parser.add_argument(
        "--output", default="data/features.csv",
        help="Where to write feature rows (default: data/features.csv)",
    )
    parser.add_argument(
        "--year", type=int, default=datetime.now().year,
        help="Year for classic log timestamps that omit it "
             "(default: current year). Set this if your logs are "
             "from December and you parse them in January.",
    )
    args = parser.parse_args()

    if not Path(args.auth_log).exists():
        print(f"Error: auth log not found: {args.auth_log}",
              file=sys.stderr)
        print("Copy it from the victim VM first "
              "(docs/03-collect-logs.md).", file=sys.stderr)
        sys.exit(1)

    # windows maps (minute, source IP) -> counters for that minute.
    windows = defaultdict(empty_window)

    logins = read_auth_log(args.auth_log, args.year, windows)
    print(f"Counted {logins} SSH login attempts from {args.auth_log}.")
    if logins == 0:
        print("Warning: no Failed/Accepted password lines found. "
              "Check you copied the right file.", file=sys.stderr)

    packets = 0
    if args.tshark_csv:
        if Path(args.tshark_csv).exists():
            packets = read_tshark_csv(args.tshark_csv, windows)
            print(f"Counted {packets} packets from {args.tshark_csv}.")
        else:
            # Missing optional file is not fatal: continue with the
            # auth log alone, but say clearly what is lost.
            print(f"Warning: tshark CSV not found: {args.tshark_csv}. "
                  "Continuing with the auth log only; port-scan "
                  "features will be 0.", file=sys.stderr)
    else:
        print("No --tshark-csv given; continuing with the auth log "
              "only. Port-scan features will be 0.")

    # Write one row per window, oldest first. The label column is
    # deliberately blank: labelling is your job, from your notebook.
    fieldnames = [
        "minute", "src_ip", "connection_count", "unique_dst_ports",
        "failed_logins", "successful_logins", "total_bytes", "label",
    ]
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for (minute, ip), w in sorted(windows.items()):
            writer.writerow({
                "minute": minute.strftime("%Y-%m-%d %H:%M"),
                "src_ip": ip,
                # With no capture, login attempts are the only
                # activity count available; use them instead of 0.
                "connection_count": w["connection_count"] or w["login_attempts"],
                "unique_dst_ports": len(w["ports"]),
                "failed_logins": w["failed_logins"],
                "successful_logins": w["successful_logins"],
                "total_bytes": w["total_bytes"],
                "label": "",
            })

    print(f"Wrote {len(windows)} feature rows to {output_path}.")
    print("Next step: open that file and fill the label column with "
          "'normal' or 'attack' for every row, using the times in "
          "your lab notebook. Then run train_model.py.")


if __name__ == "__main__":
    main()
