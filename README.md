# Detecting Port Scans and SSH Brute Force in Network Logs with Machine Learning

> **Status: work in progress.** The lab plan, guides, and analysis code are in place. Lab results will be added after I run the experiments in my own isolated two-VM lab. Any synthetic demo data in this project is for testing the pipeline only and is not presented as results.

A small, honest lab project for Sangit Dhakal. It connects networking
(CCNA, Linux, Nmap) with a first piece of AI used in defence: a simple
machine-learning model that flags unusual minutes in network and login logs.

## What this project is designed to show

- Building an isolated two-VM lab and generating both normal traffic
  and controlled attack traffic in it.
- Collecting real logs (`auth.log` and packet-capture fields) and
  turning them into numbers a model can use.
- Training a basic anomaly-detection model (Isolation Forest),
  comparing it against simple rules, and report the result honestly —
  including where the rules do better.
- Writing it up clearly enough that an internship manager can
  check your work on GitHub.

It does **not** prove production detection skill, and it should not be
described that way. A small lab with your own traffic is the correct
scope for a first project. Saying so plainly makes it more credible,
not less.

## Lab diagram (text)

```text
        Host-only / isolated virtual network (no internet route needed)
        ----------------------------------------------------------------
        |                                                              |
  +-------------------+                                  +-------------------+
  |  Kali Linux VM    |   Nmap scan, failed SSH logins   | Ubuntu / Rocky VM |
  |  (attacker)       | -------------------------------->|  (victim)         |
  |  e.g. 192.168.56.10|                                  | e.g. 192.168.56.20|
  +-------------------+                                  +-------------------+
                                                                   |
                                          auth.log + tshark capture|
                                                                   v
                                              Your analysis (this repo):
                                              parse -> features -> model
```

Use VMware host-only networking (or an isolated virtual network) so the
lab traffic cannot reach your home network or the internet. Write down
the actual IP addresses you use; the ones above are examples only.

## Safety rule — read this first

**Only ever scan or attempt logins against virtual machines you built
yourself, inside your own isolated lab.**

Never port-scan, brute-force, or test logins on college systems, an
employer's systems, a friend's computer, or anything on the internet.
The same commands that are normal lab practice on your own VM can be
illegal and harmful elsewhere. Use a fake username and a small, limited
number of failed logins for the brute-force part. No real passwords,
ever, in the lab or in anything you publish.

## Session-by-session checklist

Work through these in order. Each session ends with something saved, so
you can stop and resume without losing your place.

- [ ] **Session 1 — Setup.** Build the two VMs on a host-only network,
      confirm they can ping each other, install OpenSSH server on the
      victim and `tshark` where you will capture. See
      `docs/01-lab-setup.md`.
- [ ] **Session 2 — Normal traffic.** Across a few sittings, generate
      ordinary activity: SSH logins, ping, DNS lookups, `curl` requests,
      a file transfer. See `docs/02-generate-traffic.md`.
- [ ] **Session 3 — Attack traffic (own lab only).** Run an Nmap scan of
      the victim and a limited burst of failed SSH logins with a fake
      username. Record the exact start and end time of each attack.
- [ ] **Session 4 — Collect logs.** Copy `auth.log` from the victim and
      export your capture to CSV with `tshark`. See
      `docs/03-collect-logs.md`.
- [ ] **Session 5 — Features.** Run `src/parse_logs.py` to build
      per-minute feature rows, then label each row `normal` or `attack`
      using the times you recorded.
- [ ] **Session 6 — Model.** Run `src/train_model.py`. Read the
      comparison table: model vs simple rules. See
      `docs/04-features-and-model.md`.
- [ ] **Session 7 — Report and GitHub.** Fill in `report_template.md`
      with your real numbers, remove private details, and publish.
      Then use `cv_bullet_worksheet.md` to write your CV bullet.

## Exact run order

Run these from the top folder of this project (the folder containing
this README). First create a Python environment and install the three
libraries:

```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

**Step A — test the pipeline with synthetic demo data (do this first):**

```bash
python src/generate_sample_data.py
python src/train_model.py --input data/sample_features.csv
```

> The sample data is **synthetic** — invented by a script so you can
> check the code works before you have real logs. It is for testing
> the pipeline only. Never present sample-data numbers as your
> results, in the report, on GitHub, or on your CV.

**Step B — run it on your real lab logs:**

```bash
python src/parse_logs.py --auth-log data/auth.log --tshark-csv data/tshark.csv --output data/features.csv
# Open data/features.csv and fill in the label column: normal or attack.
python src/train_model.py --input data/features.csv
```

If you have no tshark CSV, leave `--tshark-csv` out; the parser still
works from `auth.log` alone. Every script also accepts `--help`.

Outputs land in `results/metrics.txt` and `results/anomaly_scores.png`.

## Folder guide

```text
docs/    Step-by-step guides for each session
src/     The three Python scripts, commented in plain language
data/    Your logs and feature CSVs (raw logs stay out of GitHub)
results/ Metrics file and chart produced by train_model.py
report_template.md       Fill-in technical report
cv_bullet_worksheet.md   Turn your real numbers into a CV bullet
```
