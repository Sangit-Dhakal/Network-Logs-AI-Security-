# Week 1 — LogSentry: Brute-force Login Detector

**Sangit Dhakal** · BSc (Hons) Computer Science (Cyber Security), Forbes College with APU Malaysia

I built LogSentry, a Python log parser that flags SSH brute-force bursts, 404 scanning and suspicious IPs from Linux auth and web access logs — so repeated login attacks are visible in one summary instead of buried in raw log lines.

![LogSentry summary screenshot](terminal-screenshot.png)

## Setup

No installs needed — Python 3 standard library only.

```bash
python3 logsentry.py sample_auth.log
python3 logsentry.py /var/log/auth.log access.log --json report.json
```

## What it detects

1. **SSH brute force** — more than 10 failed logins from one IP in one minute.
   Risk: an attacker guessing passwords can eventually get in. Fix: strong
   passwords/keys, disable password login where possible, rate-limit or
   fail2ban, and alert on bursts like these.
2. **404 scanning** — 10 or more HTTP 404 responses, or 10+ distinct missing
   paths, from one IP. Risk: someone is mapping the site for exposed files
   such as `/.env` or `/backup.zip`. Fix: remove sensitive files from the web
   root, block or rate-limit scanners, and review what they probed.
3. **Suspicious IPs** — a combined score across brute-force bursts, 404 scans
   and sensitive-path probes, ranked with reasons, so the riskiest source is
   reviewed first.

## Sample result

`sample_auth.log` is a **synthetic sample, labelled as such in the file**
(63 lines). It mirrors the pattern of my real lab and adds invented web lines
so the 404 detector can be demonstrated. Running LogSentry on it flags
**3 threats**, all from `192.168.126.135`: 15 failed SSH logins at 19:51 and
15 more at 19:52 for the fake user `labtest`, plus 15 × HTTP 404 across 15
distinct paths. Summary: **34 failed logins, 2 accepted, 3 flagged threats,
1 suspicious IP**. Normal traffic in the sample is not flagged — that
distinction, burst vs. ordinary mistakes, is the point of a per-minute
threshold.

## Real lab evidence behind it

Based on a two-VM lab I ran myself on **22 December 2026**: Kali Linux
(`192.168.126.135`) against my own Ubuntu VM (`192.168.126.132`), normal
traffic first, then six Nmap rounds and six rounds of failed SSH logins plus
one test attempt for the fake user `labtest` — **91 fake-user failures** in
total. No other system was touched. Against that real `auth.log` (raw log not
published; selected lines in `real-auth-evidence.txt`) the parser reported
**94 failed logins** (91 `labtest` + 3 ordinary mistypes), **3 accepted**, and
**6 brute-force bursts flagged**.

## Problem I got stuck on

My first count was wrong: my own `sudo grep "Failed password"` commands also
contain that phrase in the log, so a plain grep over-counted failures. I
fixed the parser to count only real `sshd[...]` password lines, and to expand
syslog `message repeated 2 times` lines so repeated failures are not
under-counted.

## Legal and ethical note

Only test systems you own or have written permission to test. All activity
behind this project was done on my own isolated lab VMs; no college,
employer or third-party system was scanned or logged into. The sample log is
synthetic and labelled; the raw real `auth.log` is not published.

## Limitations

- Fixed thresholds: a slow attacker under 10 failures/minute is not flagged
  as a burst, though their total still adds to the suspicious-IP score.
- The 404 detector counts the whole file, not a time window.
- IPv4 combined-format web logs and classic syslog auth lines only.

## Files

| File | What it is |
|---|---|
| `logsentry.py` | The parser / detector |
| `sample_auth.log` | Synthetic sample log, 63 lines (labelled in-file) |
| `terminal-screenshot.png` | Summary screenshot on the sample |
| `real-auth-evidence.txt` | Selected real lines from my 22 Dec 2026 lab |
| `report.txt` / `report.json` | Sample output as text and JSON |
| `log_parser.py` / `sample-log.log` | Earlier names, kept for existing links |
