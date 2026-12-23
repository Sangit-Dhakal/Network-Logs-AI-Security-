# Detecting Port Scans and SSH Brute Force in Network Logs with Machine Learning

**Author:** Sangit Dhakal  
**Lab date:** 22 December 2026  
**Repository:** https://github.com/Sangit-Dhakal/Network-Logs-AI-Security-

## Aim

I wanted to test whether a simple anomaly-detection model, trained only on normal activity from a small lab, could flag port-scan and failed-SSH minutes. I also wanted a fair comparison with hand-written rules. The rules performed better in this run, and the report keeps that result as it is.

## Lab setup

- Attacker VM: Kali Linux, hostname `sangit-dhakal`, lab address `192.168.126.135/24`
- Victim VM: Ubuntu 22.04.5 LTS, hostname `client.Ugra.com`, address `192.168.126.132/24` on `ens33`
- Hypervisor: VMware
- Services on the victim: OpenSSH on port 22 and a temporary Python HTTP server on port 8000
- Capture tool: `tcpdump` on the Ubuntu VM, filtered to traffic involving the Kali address
- Timezone: Asia/Katmandu (+0545)

All scans and login attempts targeted only my own Ubuntu VM. The failed-login exercise used the fake username `labtest` and a deliberately wrong password. I did not scan or attempt logins against college, employer, public, or other people's systems.

Kali also showed a DHCP address on another virtual network during setup. The captures and `auth.log` confirm that the analysed lab traffic came from `192.168.126.135` to `192.168.126.132`. I have not described the exact VMware adapter mode because I did not record it clearly enough to state it as fact.

## Method

### Normal traffic

I collected normal activity in two sessions.

The first capture ran during SSH activity at 13:40-13:45. The log shows accepted SSH logins from Kali at 13:41:04 and 13:41:40.

The second session used a 15-round loop from 17:14:38 to 17:28:30. Each round sent two ICMP echo requests and one HTTP request to the Ubuntu VM, followed by a random sleep. All 15 HTTP requests returned status 200 and every ping round had 0% packet loss. During this session I also made a normal SSH login, accepted at 17:16:36. The preceding minute contained three failed password attempts for the real lab account before the successful login. I kept that minute labelled normal because it was part of the ordinary login activity, not the later fake-user exercise.

### Attack traffic

The attack capture started at 19:32:46. I ran six Nmap rounds from Kali against only `192.168.126.132`:

| Round | Start | Scan |
| --- | --- | --- |
| 1 | 19:35:31 | TCP connect scan, ports 1-1000 |
| 2 | 19:36:41 | Ports 1-500, 8000, and 8080 |
| 3 | 19:37:51 | Service detection on selected ports and 1-200 |
| 4 | 19:39:07 | Ports 1000-2000 |
| 5 | 19:40:17 | Top 500 ports |
| 6 | 19:41:27 | Ports 1-1000 and 8000 |

The scans found SSH on 22/tcp and the temporary HTTP service on 8000/tcp. Service detection identified OpenSSH 8.9p1 Ubuntu and Python SimpleHTTPServer 0.6.

Round 3 crossed a minute boundary. Most scan packets were in 19:37, while the HTTP service-probe continuation produced 50 Kali-to-Ubuntu packets in 19:38, all to port 8000. I labelled 19:38 as attack because those packets were part of the same Nmap round. This is a useful example of how minute windows can split one action into a loud minute and a much quieter minute.

For the failed-SSH exercise, I first made one test attempt at 19:50. I then ran six rounds of 15 attempts with the fake username `labtest`, starting at 19:51:30 and ending at 19:57:56. That gives 91 fake-user failures in total: one test attempt plus 90 round attempts. Every attempt failed as intended.

### Log collection and labelling

I collected three packet captures and Ubuntu's `/var/log/auth.log`:

- `capture-2026-12-22-a.pcap`: 225 packets in total, 115 from Kali to Ubuntu
- `capture-2026-12-22-normal2.pcap`: 338 packets in total, 177 from Kali to Ubuntu
- `capture-2026-12-22-attack.pcap`: 11,312 packets in total, 5,581 from Kali to Ubuntu

The raw captures and raw `auth.log` are not published. The labelled per-minute feature table is published as `data/features-labelled.csv`, with the minute labels in `data/labels.csv`.

Only minutes with Kali-to-Ubuntu activity or a relevant SSH password event became feature windows. Idle minutes were not added as normal examples. That choice keeps the dataset tied to recorded activity, but it also means the model did not learn from long quiet periods.

## Features

Activity was grouped into one-minute windows for the Kali source address. Each window has five numeric features:

| Feature | Meaning in this run |
| --- | --- |
| `connection_count` | Number of Kali-to-Ubuntu packets in the minute. The column name came from the starter project; it is a packet count, not a count of completed connections. |
| `unique_dst_ports` | Number of distinct TCP or UDP destination ports contacted by Kali |
| `failed_logins` | Failed SSH password events recorded by `sshd` |
| `successful_logins` | Accepted SSH password events recorded by `sshd` |
| `total_bytes` | Sum of captured frame lengths for Kali-to-Ubuntu packets |

The dataset contains 32 activity windows: 18 normal and 14 attack. The attack windows consist of seven scan-related minutes, including the 19:38 service-probe continuation, and seven failed-SSH minutes, including the single test attempt at 19:50.

Two log-parsing details mattered:

1. A plain search for “Failed password” also matched my own `sudo grep` command lines in `auth.log`. The final parser counts only real `sshd[...]` password lines.
2. Syslog compressed three ordinary failed attempts into one explicit line plus `message repeated 2 times`. The final parser counts that as three failures.

Across the whole log, the parser found 94 failed password events from Kali and three accepted logins. The 94 failures consist of 91 fake-user `labtest` attempts and the three ordinary failed attempts before the successful 17:16 login.

## Model and rule baseline

The model is an Isolation Forest from scikit-learn. It was trained only on normal windows from the training split. The settings were fixed before evaluation:

- `n_estimators=200`
- `contamination=0.05`
- `random_state=42`

The 32 windows were split with a stratified 70/30 split using `random_state=42`. The training set contained 22 windows, of which 12 were normal and used to fit the model. The held-out test set contained 10 windows: six normal and four attack.

The rule baseline was also fixed in the starter code before the real evaluation. It alerts when either condition is true:

- `unique_dst_ports > 20`, or
- `failed_logins > 10`

These thresholds describe the loud patterns this lab was designed to generate: a scan touching many ports in one minute, or a burst of failed logins in one minute.

## Results

| Detector | Precision | Recall | F1 | False positives | Attacks caught |
| --- | ---: | ---: | ---: | ---: | ---: |
| Isolation Forest | 0.50 | 0.25 | 0.33 | 1 | 1 of 4 |
| Rule baseline | 1.00 | 0.50 | 0.67 | 0 | 2 of 4 |

Raw held-out counts:

- Isolation Forest: TP=1, FP=1, FN=3, TN=5
- Rule baseline: TP=2, FP=0, FN=2, TN=6

![Isolation Forest anomaly scores for the held-out windows](results/anomaly_scores.svg)

The held-out attack windows were:

| Minute | Activity | Model | Rules |
| --- | --- | --- | --- |
| 19:38 | HTTP service-probe continuation: 50 packets, 1 destination port, 0 failed logins | Missed | Missed |
| 19:50 | Single fake-user test: 14 packets, 1 destination port, 1 failed login | Missed | Missed |
| 19:41 | Port scan: 1,005 packets, 1,001 destination ports | Flagged | Flagged |
| 19:54 | Failed-SSH round: 210 packets, 1 destination port, 15 failed logins | Missed | Flagged |

The model's one false positive was 13:41, a normal minute with two accepted SSH logins, 63 Kali-to-Ubuntu packets, and 10,307 bytes. It was the busiest normal minute in the dataset. The model treated that busy but legitimate SSH minute as more unusual than three of the four held-out attack minutes.

As a descriptive check across all 32 labelled windows, the fixed rules flagged 12 of the 14 attack minutes and none of the 18 normal minutes. The two rule misses were the same edge cases: 19:38 and 19:50. This all-window count is not a held-out evaluation, so it should not replace the test-set result above.

## Discussion: model vs rules

The rules did better because the main attacks were loud and matched the two patterns the rules were written for. A scan touching hundreds of ports and a minute with 15 failed logins are easy to separate with direct thresholds.

The Isolation Forest had only 12 normal training windows. Many of those windows were almost identical quiet ping-and-HTTP minutes: eight packets, one destination port, and 688 bytes. With so little normal variety, a legitimate SSH-heavy minute could look unusual, while the failed-SSH attack minute scored just below the flagging threshold.

The test split also contained both edge-case attack minutes. The single test login at 19:50 looked close to ordinary activity, and the 19:38 service-probe continuation no longer had the many-port pattern of the scan minute before it. Those misses are informative. They show that per-minute features can hide the shape of an action when it crosses a boundary or when only one attempt is made.

I did not tune contamination, change the split, scale the features, or remove the edge cases after seeing the result. Doing any of those to improve the headline score would make the evaluation less honest. A later run can test log-scaled features or a larger and more varied normal dataset, but that should be reported as a new experiment.

## Limitations

- This was one small lab with two VMs, one source address, one victim, and one day of activity.
- Normal traffic was generated by me and was much more regular than real user behaviour.
- Only activity minutes were included. Long idle periods were not represented as normal windows.
- The main attacks were loud: broad TCP connect scans and 15 failed logins in a minute. I did not test a slow scan, a distributed login attempt, or password spraying across many accounts.
- Minute boundaries split the service-detection scan into 19:37 and 19:38. The second minute was much harder to detect.
- `connection_count` is a packet count. It does not distinguish completed connections, retransmissions, or different TCP flag patterns.
- The model used raw feature scales. Packet counts and byte totals are much larger than login counts, which may affect how the trees isolate windows.
- The held-out test set had only four attack windows, so one window changed recall by 25 percentage points.
- The exact VMware adapter mode was not recorded clearly enough to claim a specific host-only configuration in this report.

This project does not show production detection ability. It shows a complete first lab workflow: generate controlled traffic, collect logs, build features, evaluate a model against rules, and explain the misses.

## What I learned

- Log parsing needs care. Counting text matches without checking the process name would have included my own `sudo grep` commands as login failures.
- Syslog repetition lines still represent real events. Ignoring `message repeated 2 times` would have undercounted ordinary failed attempts.
- A scan does not respect minute boundaries. The 19:38 continuation looked like a small HTTP-only minute even though it belonged to an Nmap service-detection round.
- More data is not only about collecting more attack examples. The model needed more varied normal behaviour, especially normal SSH sessions of different lengths.
- Simple rules are hard to beat when the attack pattern is known and loud. Machine learning has to earn its place by catching useful patterns that rules miss, without creating too much analyst work through false positives.
- Small test sets need raw counts beside percentages. “1 of 4” is clearer and more honest than presenting recall as a precise-looking score.

## Reproducing this project

Install the dependencies:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Run the model on the published labelled features:

```bash
python src/train_model.py --input data/features-labelled.csv
```

To rebuild the feature table from private raw evidence, place the captures and `auth.log` under `data/raw/` and run:

```bash
python src/build_features.py \
  --auth-log data/raw/auth.log \
  --pcap data/raw/capture-2026-12-22-a.pcap \
  --pcap data/raw/capture-2026-12-22-normal2.pcap \
  --pcap data/raw/capture-2026-12-22-attack.pcap \
  --labels data/labels.csv \
  --src-ip 192.168.126.135 \
  --dst-ip 192.168.126.132 \
  --output data/features-labelled.csv
```

The synthetic sample data in the starter scripts is only for checking that the pipeline runs. None of the numbers in this report come from synthetic data.
