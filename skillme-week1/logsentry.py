#!/usr/bin/env python3
"""
SkillMe Week 1 - Log parser / threat detector
Author: Sangit Dhakal

Parses two common log formats in one pass:
  1. Linux auth.log  (sshd accepted / failed password lines)
  2. Apache / Nginx combined access log

Flags:
  * SSH brute force   - many failed logins from one IP in one minute
  * 404 scanning      - many HTTP 404s / distinct paths from one IP
  * Suspicious IPs    - combined score across all signals

Only real `sshd[...]` password lines are counted. Sudo command lines that
merely contain the words "Failed password" (e.g. a grep for them) are
ignored, and syslog "message repeated N times" lines are expanded.
That detail came from my own two-VM lab on 22 Dec 2026, where a plain
grep over-counted the failures.

Usage:
  python3 log_parser.py sample-log.log
  python3 log_parser.py /var/log/auth.log access.log --json report.json
  python3 log_parser.py sample-log.log --brute-threshold 10 --scan-threshold 10
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict

# Dec 22 19:50:44 client sshd[3024]: Failed password for invalid user labtest from 192.168.126.135 port 51024 ssh2
AUTH_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}):\d{2}\s+\S+\s+"
    r"sshd\[\d+\]:\s+(?P<result>Failed|Accepted) password for "
    r"(?:invalid user\s+)?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
# Dec 22 17:15:34 client sshd[2571]: message repeated 2 times: [ Failed password for ... ]
REPEAT_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}):\d{2}\s+\S+\s+"
    r"sshd\[\d+\]:\s+message repeated (?P<count>\d+) times: \[\s*"
    r"(?P<result>Failed|Accepted) password for (?:invalid user\s+)?"
    r"(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
# 192.168.126.135 - - [22/Dec/2026:19:52:10 +0545] "GET /admin HTTP/1.1" 404 153
WEB_RE = re.compile(
    r'^(?P<ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+'
    r'\[(?P<date>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+'
    r'(?P<status>\d{3})\b'
)

SUSPICIOUS_PATHS = (
    "/wp-admin", "/wp-login", "/.env", "/phpmyadmin", "/admin",
    "/.git", "/config", "/backup", "/shell", "/etc/passwd",
)


def parse(lines):
    """Return per-IP counters from an iterable of log lines."""
    failed_by_ip_minute = Counter()      # (ip, "Dec 22 19:51") -> count
    failed_users = defaultdict(Counter)  # ip -> Counter(user)
    accepted = Counter()                 # ip -> count
    web_status = defaultdict(Counter)    # ip -> Counter(status)
    web_404_paths = defaultdict(set)     # ip -> {distinct 404 paths}
    web_suspicious_paths = defaultdict(Counter)
    parsed = {"auth": 0, "web": 0, "ignored": 0}

    for line in lines:
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue

        m = REPEAT_RE.match(line)
        repeat = 1
        if m:
            repeat = int(m.group("count"))  # additional occurrences
            parsed["auth"] += repeat
        else:
            m = AUTH_RE.match(line)
            if m:
                parsed["auth"] += 1

        if m:
            ip, user = m.group("ip"), m.group("user")
            minute = f'{m.group("mon")} {m.group("day")} {m.group("time")}'
            if m.group("result") == "Failed":
                failed_by_ip_minute[(ip, minute)] += repeat
                failed_users[ip][user] += repeat
            else:
                accepted[ip] += repeat
            continue

        m = WEB_RE.match(line)
        if m:
            parsed["web"] += 1
            ip, status, path = m.group("ip"), m.group("status"), m.group("path")
            web_status[ip][status] += 1
            if status == "404":
                web_404_paths[ip].add(path.split("?")[0])
            if any(path.lower().startswith(p) for p in SUSPICIOUS_PATHS):
                web_suspicious_paths[ip][path.split("?")[0]] += 1
            continue

        parsed["ignored"] += 1

    return {
        "parsed": parsed,
        "failed_by_ip_minute": failed_by_ip_minute,
        "failed_users": failed_users,
        "accepted": accepted,
        "web_status": web_status,
        "web_404_paths": web_404_paths,
        "web_suspicious_paths": web_suspicious_paths,
    }


def analyse(data, brute_threshold=10, scan_threshold=10):
    """Turn counters into flagged findings and a suspicious-IP ranking."""
    findings = []
    score = Counter()
    reasons = defaultdict(list)

    # 1) SSH brute force: failed logins per IP per minute
    for (ip, minute), count in sorted(data["failed_by_ip_minute"].items()):
        if count > brute_threshold:
            users = ", ".join(
                f"{u} x{c}" for u, c in data["failed_users"][ip].most_common(3)
            )
            findings.append({
                "type": "SSH brute force", "ip": ip, "minute": minute,
                "count": count,
                "detail": f"{count} failed logins in one minute (users: {users})",
            })
            score[ip] += count
            reasons[ip].append(f"brute-force burst {minute} ({count}/min)")

    # Failed logins below the burst threshold still count toward suspicion.
    for ip, users in data["failed_users"].items():
        total_failed = sum(users.values())
        if not any(f["ip"] == ip and f["type"] == "SSH brute force" for f in findings):
            if total_failed >= 3:
                score[ip] += total_failed
                reasons[ip].append(f"{total_failed} failed logins total")

    # 2) 404 scanning: many 404s and/or many distinct missing paths
    for ip, statuses in data["web_status"].items():
        not_found = statuses.get("404", 0)
        distinct = len(data["web_404_paths"][ip])
        if not_found >= scan_threshold or distinct >= scan_threshold:
            sample = ", ".join(sorted(data["web_404_paths"][ip])[:5])
            findings.append({
                "type": "404 scanning", "ip": ip, "minute": "-",
                "count": not_found,
                "detail": f"{not_found} x 404 across {distinct} distinct paths (e.g. {sample})",
            })
            score[ip] += not_found
            reasons[ip].append(f"404 scan ({not_found} hits, {distinct} paths)")

    # 3) Probes for sensitive paths, whatever the status code
    for ip, paths in data["web_suspicious_paths"].items():
        total = sum(paths.values())
        if total:
            score[ip] += total * 2
            reasons[ip].append(
                "sensitive-path probes: " + ", ".join(sorted(paths)[:4])
            )

    suspicious = [
        {"ip": ip, "score": s, "reasons": reasons[ip],
         "accepted_logins": data["accepted"].get(ip, 0)}
        for ip, s in score.most_common()
    ]
    return findings, suspicious


def render(files, data, findings, suspicious, brute_threshold, scan_threshold):
    p = data["parsed"]
    out = []
    out.append("=" * 68)
    out.append("LOG THREAT REPORT  -  Sangit Dhakal (SkillMe Week 1)")
    out.append("=" * 68)
    out.append(f"Input            : {', '.join(files)}")
    out.append(f"Lines parsed     : {p['auth']} auth events, {p['web']} web requests, "
               f"{p['ignored']} ignored")
    out.append(f"Thresholds       : >{brute_threshold} failed logins/min = brute force, "
               f">={scan_threshold} x 404 = scanning")
    out.append("")
    out.append(f"FLAGGED THREATS ({len(findings)})")
    out.append("-" * 68)
    if findings:
        for f in findings:
            out.append(f"[!] {f['type']:<16} {f['ip']:<16} {f['minute']}")
            out.append(f"    {f['detail']}")
    else:
        out.append("    none above threshold")
    out.append("")
    out.append("SUSPICIOUS IPs (ranked by score)")
    out.append("-" * 68)
    if suspicious:
        for s in suspicious:
            out.append(f"  {s['ip']:<16} score={s['score']:<5} "
                       f"accepted logins={s['accepted_logins']}")
            for r in s["reasons"]:
                out.append(f"      - {r}")
    else:
        out.append("    none")
    out.append("")
    total_failed = sum(sum(u.values()) for u in data["failed_users"].values())
    total_accepted = sum(data["accepted"].values())
    out.append(f"SUMMARY: {total_failed} failed logins, {total_accepted} accepted logins, "
               f"{len(findings)} flagged threat(s), {len(suspicious)} suspicious IP(s)")
    out.append("=" * 68)
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Parse auth/web logs and flag threats.")
    ap.add_argument("files", nargs="+", help="auth.log and/or Apache/Nginx access log")
    ap.add_argument("--brute-threshold", type=int, default=10,
                    help="failed logins per IP per minute to flag (default 10)")
    ap.add_argument("--scan-threshold", type=int, default=10,
                    help="404 responses per IP to flag as scanning (default 10)")
    ap.add_argument("--json", metavar="PATH", help="also write findings as JSON")
    args = ap.parse_args(argv)

    lines = []
    for path in args.files:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines.extend(fh.readlines())
        except OSError as exc:
            print(f"error: cannot read {path}: {exc}", file=sys.stderr)
            return 1

    data = parse(lines)
    findings, suspicious = analyse(data, args.brute_threshold, args.scan_threshold)
    print(render(args.files, data, findings, suspicious,
                 args.brute_threshold, args.scan_threshold))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"files": args.files, "parsed": data["parsed"],
                       "findings": findings, "suspicious_ips": suspicious},
                      fh, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
