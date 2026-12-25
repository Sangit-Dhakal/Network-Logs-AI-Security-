# SkillMe Week 1 — Log Parser / Threat Detection

**Sangit Dhakal** · BSc (Hons) Computer Science (Cyber Security), Forbes College with APU Malaysia
Networking-first student, Chitwan, Nepal. Part-time alongside college.

## What I built

`log_parser.py` — a Python script (standard library only, no installs) that reads
Linux `auth.log` and Apache/Nginx combined access logs in one pass and flags:

1. **SSH brute force** — more than 10 failed logins from one IP in one minute
2. **404 scanning** — 10 or more HTTP 404 responses, or 10+ distinct missing
   paths, from one IP
3. **Suspicious IPs** — a combined score across brute-force bursts, 404 scans
   and probes for sensitive paths (`/.env`, `/wp-admin`, `/phpmyadmin`, …),
   ranked with the reasons listed

It prints a clean summary report and can also write findings as JSON
(`--json report.json`). Thresholds are flags, not hard-coded.

```bash
python3 log_parser.py sample-log.log
python3 log_parser.py /var/log/auth.log access.log --json report.json
```

## Patterns detected in the sample

`sample-log.log` is a **synthetic sample, labelled as such in the file**. It
mirrors the pattern of my real lab (below) and adds invented web lines so the
404 detector can be demonstrated. Running the parser on it flags 3 threats,
all from `192.168.126.135`:

- 15 failed SSH logins in the 19:51 minute and 15 more at 19:52, all for the
  fake user `labtest` — a textbook brute-force burst
- 15 × HTTP 404 across 15 distinct paths (`/.env`, `/.git/config`, `/admin`,
  `/backup.zip`, …) — directory/endpoint scanning, not a human browsing
- The same IP scores 65 and also has 2 accepted logins, which is exactly the
  combination an analyst should look at first

Normal traffic in the sample (a second IP with ordinary 200s and one stray
404, plus my own 3 mistyped passwords before a successful login) is not
flagged. That distinction — burst vs. ordinary mistakes — is the point of a
per-minute threshold.

## Real lab evidence behind it

This is based on a two-VM lab I ran myself on **22 December 2026**: Kali Linux
(`192.168.126.135`) against my own Ubuntu VM (`192.168.126.132`), normal
traffic first, then six Nmap rounds and six rounds of 15 failed SSH logins
plus one test attempt for the fake user `labtest` — **91 fake-user failures**
in total. No other system was touched.

I ran this parser against that real `auth.log` (raw log not published;
selected lines are in `real-auth-evidence.txt`). It reported:

- **94 failed logins** (91 `labtest` + 3 ordinary mistypes), **3 accepted**
- **6 brute-force bursts flagged**, 15 failures in each of the minutes
  19:51, 19:52, 19:54, 19:55, 19:56 and 19:57, all from `192.168.126.135`

Two parsing details from that lab are built in:

- Only real `sshd[...]` password lines are counted. My own
  `sudo grep "Failed password"` commands also contain that phrase, and a
  plain grep over-counts because of them.
- Syslog `message repeated 2 times` lines are expanded, so repeated failures
  are not under-counted.

The fuller project — 32 labelled per-minute windows, an Isolation Forest
model (caught 1 of 4 held-out attacks) against a rule baseline (2 of 4, no
false positives) — is public at
https://github.com/Sangit-Dhakal/Network-Logs-AI-Security- . The honest lesson
from it: clear rules beat a small-data model when the attack is loud and the
pattern is known, which is why this Week 1 tool is rule-based.

## Limitations

- Thresholds are fixed rules; a slow attacker staying under 10 failures a
  minute would not be flagged as a burst (their total still adds to the
  suspicious-IP score).
- The 404 detector counts the whole file, not a time window.
- It reads IPv4 combined-format web logs and classic syslog auth lines;
  systemd-journal JSON and IPv6 would need new patterns.

## Files

| File | What it is |
|---|---|
| `log_parser.py` | The parser / detector |
| `sample-log.log` | Synthetic sample log (labelled in-file) |
| `real-auth-evidence.txt` | Selected real lines from my 22 Dec 2026 lab |
| `terminal-screenshot.png` | Parser output on the sample |
| `report.txt` / `report.json` | Same output as text and JSON |
| `linkedin-caption.md` | Draft post caption (not posted) |
