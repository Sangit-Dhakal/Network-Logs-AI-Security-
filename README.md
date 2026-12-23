# Detecting Port Scans and SSH Brute Force in Network Logs with Machine Learning

> **Status: first lab run complete.** I ran the experiment in my own two-VM lab on 22 December 2026. The simple rules beat the Isolation Forest on the held-out test set. The full method, misses, and limitations are in [report.md](report.md).

This project connects my networking background with a first piece of AI used in defence. I generated normal traffic, controlled Nmap scans, and limited failed SSH logins in an isolated lab, turned the packet captures and `auth.log` into per-minute features, and compared an Isolation Forest model with hand-written detection rules.

## Result in brief

The labelled dataset contains 32 activity windows: 18 normal and 14 attack. Evaluation used a stratified held-out test set of 10 windows: six normal and four attack.

| Detector | Precision | Recall | F1 | False positives | Attacks caught |
| --- | ---: | ---: | ---: | ---: | ---: |
| Isolation Forest | 0.50 | 0.25 | 0.33 | 1 | 1 of 4 |
| Rule baseline | 1.00 | 0.50 | 0.67 | 0 | 2 of 4 |

The model flagged a busy normal SSH minute and missed a failed-SSH round, a single test login, and the quieter continuation of a service-detection scan. I kept the settings and split fixed after seeing the result instead of tuning them to improve the score.

![Isolation Forest anomaly scores](results/anomaly_scores.svg)

## Lab

```text
Kali Linux VM                         Ubuntu 22.04.5 LTS VM
192.168.126.135  ------------------>  192.168.126.132
normal traffic, Nmap scans,           OpenSSH, temporary HTTP server,
fake-user failed SSH logins           tcpdump captures, auth.log
```

All activity targeted only my own Ubuntu VM. The failed-login exercise used the fake username `labtest`, one test attempt, and six rounds of 15 attempts. Raw packet captures and the raw `auth.log` are not published.

## Reproduce the result

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python src/train_model.py --input data/features-labelled.csv
```

Outputs are written to `results/metrics.txt`, `results/anomaly_scores.png`, and `results/anomaly_scores.svg`.

The published feature table can be rebuilt from the private raw evidence with `src/build_features.py`; the exact command is in [report.md](report.md#reproducing-this-project).

## Repository guide

```text
report.md                 Full lab report and limitations
data/features-labelled.csv Published per-minute features and labels
data/labels.csv            Minute labels used to rebuild the features
results/                   Metrics and anomaly-score chart
src/build_features.py      Auth-log and pcap feature builder
src/parse_logs.py          Starter auth-log/tshark-CSV parser
src/train_model.py         Isolation Forest and rule-baseline evaluation
src/generate_sample_data.py Synthetic pipeline-test data generator
docs/                      Original session-by-session lab guides
report_template.md         Blank report template from the starter kit
```

The synthetic sample data is only for checking that the code runs. It is not lab evidence, and none of the reported results come from it.

## Safety

Only scan or attempt logins against systems you own or are explicitly authorised to test, inside an isolated lab. Use a fake username and a limited number of attempts for failed-login exercises. Never publish real passwords, raw authentication logs, or packet captures without checking what they contain.
