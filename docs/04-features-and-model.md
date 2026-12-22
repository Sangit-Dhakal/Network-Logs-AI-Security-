# 04 — Features and model

Goal: understand what the scripts compute, in plain words, so you can
explain every number in your report and in an interview.

## From logs to features

Raw log lines are text. A model needs numbers. So
`src/parse_logs.py` groups activity into **one-minute windows, per
source IP address**, and counts five things in each window. Each
window becomes one row in `data/features.csv`. These five numbers
are called **features**.

| Feature | What it counts | Why it helps |
| --- | --- | --- |
| `connection_count` | Packets/connections seen from that IP in that minute (from the tshark CSV; if there is no CSV, login attempts are counted instead) | Attacks usually create far more activity than normal use |
| `unique_dst_ports` | How many different destination ports that IP touched in the minute | A port scan touches many ports; normal use touches one or two |
| `failed_logins` | Failed SSH password attempts in the minute | A brute-force burst produces many failures at once |
| `successful_logins` | Accepted SSH logins in the minute | Normal use includes successes; a pure attack minute usually has none |
| `total_bytes` | Total packet size from that IP in the minute | Scans and transfers move different amounts of data than a login |

After parsing, **you** add the label: open `data/features.csv` and
fill the `label` column with `normal` or `attack` for each row,
using the start/end times in your lab notebook. A minute that
contains any part of an attack is labelled `attack`. Labelling by
hand from your own notes is what makes the evaluation meaningful.

## The model: Isolation Forest, in simple terms

Isolation Forest is an anomaly-detection model. The idea: normal
windows look similar to each other, so they are hard to separate
("isolate") from the crowd; unusual windows stand apart, so random
splits of the data isolate them quickly. The model builds many
random decision trees on your **normal** windows and scores each
window by how easily it gets isolated. Easy to isolate = high
anomaly score = flagged.

Two consequences worth stating in your report:

- The model never needs examples of attacks to train. It learns
  "normal" and flags departures from it. That is realistic: in a
  real network you rarely have labelled attacks.
- An anomaly score is a starting point for an analyst, not a verdict.
  Unusual is not always malicious — a big legitimate file transfer
  can look odd too. Those cases are your false positives.

`src/train_model.py` trains on normal windows, then evaluates on
labelled windows it can check against your labels. If the dataset
is large enough it holds back a test set the model has not seen;
if the dataset is small it says so and evaluates on everything,
which makes the numbers optimistic. Either way, it prints which
mode it used. A fixed `random_state` means you get the same result
every run, so your report numbers are reproducible.

One setting needs a plain explanation: `contamination`, default
`0.05`. It tells the model roughly what share of minutes to treat
as unusual — about 5% — and the model uses that to set its flagging
threshold. Pick this value from what you expect *before* evaluating,
and record it in your report. Trying several values and keeping
whichever makes the test numbers look best is a quiet form of
cheating: the test set stops being an honest check. (The library's
own default assumes the training data already contains outliers;
since we train on normal windows only, that default would flag far
too many ordinary minutes, which is why the script sets `0.05`.)

## The rule baseline: what a human would write

Before trusting any model, compare it with the simple rules a SOC
analyst might write by hand. This project uses:

> Alert if `unique_dst_ports > 20` in a minute **or**
> `failed_logins > 10` in a minute.

Those thresholds are a starting point, not a law. If you change
them, write down why. If the rules beat the model on your data,
report that — it is a real finding, and explaining *why* (small
data, very distinct attacks) shows better judgement than hiding it.

## Precision, recall, false positives

Both the model and the rules are scored the same way:

- **Precision** — of the windows flagged as attacks, how many really
  were attacks? Low precision means many false alarms.
- **Recall** — of the real attack windows, how many were flagged?
  Low recall means attacks slipped through.
- **False positives** — normal windows wrongly flagged. Each one is
  work for an analyst, so the raw count matters, not just rates.
- **F1** — a single number balancing precision and recall, handy for
  comparing the model and the rules at a glance.

With a small lab dataset, one window more or less changes these
numbers a lot. Report the counts (for example, "flagged 9 of 10
attack windows, with 2 false positives") alongside any percentages.

## Reading your results honestly

Expect the attacks in this lab to be easy to spot — a 1,000-port
scan does not resemble normal use. Strong numbers here show the
pipeline works; they do not show the model would perform the same
on a real network with hundreds of users. Your report's limitations
section is where you say exactly that.
