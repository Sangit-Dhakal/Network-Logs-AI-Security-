#!/usr/bin/env python3
"""Build labelled per-minute features from auth.log and classic pcaps.

This is the reproducible path used for the 22 December 2026 lab run.
It counts only Kali -> Ubuntu packets and only real sshd password
lines. Sudo command lines that merely mention "Failed password" are
ignored, while syslog's "message repeated N times" lines are counted
as N additional failures.

Example:
  python src/build_features.py \
    --auth-log data/raw/auth.log \
    --pcap data/raw/capture-a.pcap \
    --pcap data/raw/capture-normal.pcap \
    --pcap data/raw/capture-attack.pcap \
    --labels data/labels.csv \
    --src-ip 192.168.126.135 --dst-ip 192.168.126.132 \
    --output data/features-labelled.csv
"""

import argparse
import csv
import re
import struct
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

AUTH_RE = re.compile(
    r"sshd\[\d+\]: (?:message repeated (\d+) times: \[ )?"
    r"(Failed|Accepted) password for .* from (\d+\.\d+\.\d+\.\d+)"
)
CLASSIC_RE = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}):(\d{2}):(\d{2})")


def empty():
    return {
        "connection_count": 0,
        "ports": set(),
        "failed_logins": 0,
        "successful_logins": 0,
        "total_bytes": 0,
    }


def auth_minute(line, year):
    match = ISO_RE.match(line)
    if match:
        return f"{match.group(1)} {match.group(2)}:{match.group(3)}"
    match = CLASSIC_RE.match(line)
    if match:
        parsed = datetime.strptime(
            f"{year} {match.group(1)} {match.group(2)} "
            f"{match.group(3)}:{match.group(4)}",
            "%Y %b %d %H:%M",
        )
        return parsed.strftime("%Y-%m-%d %H:%M")
    return None


def parse_auth(path, year, src_ip, windows):
    failed = accepted = 0
    for line in Path(path).open(errors="replace"):
        match = AUTH_RE.search(line)
        if not match or match.group(3) != src_ip:
            continue
        minute = auth_minute(line, year)
        if not minute:
            continue
        repeats = int(match.group(1) or 0)
        count = repeats if repeats else 1
        if match.group(2) == "Failed":
            windows[minute]["failed_logins"] += count
            failed += count
        else:
            windows[minute]["successful_logins"] += count
            accepted += count
    return failed, accepted


def parse_pcap(path, src_ip, dst_ip, tz, windows):
    """Parse a classic pcap with Ethernet, Linux-cooked, or raw-IP frames."""
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise ValueError(f"{path}: too small to be a pcap")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian, nano = "<", magic == b"\x4d\x3c\xb2\xa1"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian, nano = ">", magic == b"\xa1\xb2\x3c\x4d"
    else:
        raise ValueError(f"{path}: not a classic pcap (magic {magic.hex()})")

    linktype = struct.unpack(endian + "I", data[20:24])[0]
    offset = packets = kept = 0
    offset = 24
    while offset + 16 <= len(data):
        ts_sec, _ts_frac, incl_len, _orig_len = struct.unpack(
            endian + "IIII", data[offset:offset + 16]
        )
        offset += 16
        frame = data[offset:offset + incl_len]
        offset += incl_len
        if len(frame) < incl_len:
            break
        packets += 1

        if linktype == 1:  # Ethernet
            if len(frame) < 14:
                continue
            ethertype = struct.unpack(">H", frame[12:14])[0]
            ip = frame[14:]
            if ethertype == 0x8100 and len(frame) >= 18:  # VLAN tag
                ethertype = struct.unpack(">H", frame[16:18])[0]
                ip = frame[18:]
            if ethertype != 0x0800:
                continue
        elif linktype == 113:  # Linux cooked capture v1
            if len(frame) < 16 or struct.unpack(">H", frame[14:16])[0] != 0x0800:
                continue
            ip = frame[16:]
        elif linktype in (12, 101):  # Raw IP
            ip = frame
        else:
            raise ValueError(f"{path}: unsupported linktype {linktype}")

        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 0x0F) * 4
        src = ".".join(str(byte) for byte in ip[12:16])
        dst = ".".join(str(byte) for byte in ip[16:20])
        if src != src_ip or dst != dst_ip:
            continue

        minute = (
            datetime.fromtimestamp(ts_sec, tz=timezone.utc)
            .astimezone(tz)
            .strftime("%Y-%m-%d %H:%M")
        )
        window = windows[minute]
        window["connection_count"] += 1
        window["total_bytes"] += incl_len
        if ip[9] in (6, 17) and len(ip) >= ihl + 4:  # TCP or UDP
            window["ports"].add(struct.unpack(">H", ip[ihl + 2:ihl + 4])[0])
        kept += 1
    return packets, kept


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auth-log", required=True)
    parser.add_argument("--pcap", action="append", required=True)
    parser.add_argument("--labels", required=True, help="CSV with minute,label")
    parser.add_argument("--src-ip", required=True)
    parser.add_argument("--dst-ip", required=True)
    parser.add_argument("--year", type=int, default=2026)
    parser.add_argument("--utc-offset-minutes", type=int, default=345,
                        help="Lab timezone offset; 345 = Asia/Katmandu")
    parser.add_argument("--output", default="data/features-labelled.csv")
    args = parser.parse_args()

    labels = {}
    with Path(args.labels).open(newline="") as handle:
        for row in csv.DictReader(handle):
            labels[row["minute"]] = row["label"].strip().lower()

    windows = defaultdict(empty)
    failed, accepted = parse_auth(args.auth_log, args.year, args.src_ip, windows)
    print(f"Real sshd password events from {args.src_ip}: "
          f"{failed} failed, {accepted} accepted")

    tz = timezone(timedelta(minutes=args.utc_offset_minutes))
    for pcap in args.pcap:
        total, kept = parse_pcap(pcap, args.src_ip, args.dst_ip, tz, windows)
        print(f"{pcap}: {total} packets, {kept} {args.src_ip} -> {args.dst_ip}")

    rows = []
    unlabelled = []
    for minute in sorted(windows):
        window = windows[minute]
        row = {
            "minute": minute,
            "src_ip": args.src_ip,
            "connection_count": window["connection_count"],
            "unique_dst_ports": len(window["ports"]),
            "failed_logins": window["failed_logins"],
            "successful_logins": window["successful_logins"],
            "total_bytes": window["total_bytes"],
            "label": labels.get(minute, ""),
        }
        (rows if row["label"] else unlabelled).append(row)

    if unlabelled:
        print("Unlabelled activity minutes; review before training:")
        for row in unlabelled:
            print(" ", row)
        raise SystemExit(2)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} labelled windows to {output}")


if __name__ == "__main__":
    main()
