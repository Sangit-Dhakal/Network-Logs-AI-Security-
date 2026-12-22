# 03 — Collect logs

Goal: get two files off the victim VM and into this project's `data/`
folder — the SSH auth log, and a CSV exported from your packet
capture.

## 1. Copy the auth log

On Ubuntu the SSH login log is `/var/log/auth.log`; on Rocky it is
`/var/log/secure`. Copy it to a name this project expects, then move
it to the machine where you run the Python scripts:

```bash
# On the victim:
sudo cp /var/log/auth.log ~/auth.log        # Ubuntu
sudo cp /var/log/secure ~/auth.log          # Rocky
sudo chown $USER ~/auth.log

# From Kali (or your host), pull it across:
scp <your-lab-user>@<victim-ip>:~/auth.log data/auth.log
```

Open the copy and read a few lines before going further. You are
looking for lines containing `Failed password` and
`Accepted password`, each with a timestamp and a source IP address.
If those lines are missing, stop and fix logging first — the rest
of the pipeline depends on them.

One caution: log files rotate. If your sessions span several days,
older entries may have moved to `auth.log.1` or a compressed file.
Copy those too and combine them in date order if needed, or collect
the log after each session and keep dated copies.

## 2. Export the capture to CSV with tshark

The parser does not read `.pcap` files directly. Instead, use
`tshark` to export the fields it needs — time, source and
destination IP, destination port, and packet size — as CSV:

```bash
tshark -r capture.pcap -T fields \
  -e frame.time_epoch \
  -e ip.src \
  -e ip.dst \
  -e tcp.dstport \
  -e udp.dstport \
  -e frame.len \
  -E header=y -E separator=, -E quote=d \
  > data/tshark.csv
```

If you captured in several sessions, export each capture and combine
the CSVs, keeping only one header row. A quick check: open the CSV
and confirm the header row names match the fields above and the rows
contain IP addresses and port numbers.

No capture? The project still works from `auth.log` alone — the
parser treats the tshark CSV as optional. But without it you lose
the port-scan signal (`unique_dst_ports`), because SSH logs alone
cannot show a scan. For this project, the capture is worth doing.

## 3. What to remove before publishing anything

Raw logs and captures can contain private details. Before anything
goes to GitHub:

- **Never publish** `auth.log`, `.pcap` files, or `data/tshark.csv`.
  The included `.gitignore` already excludes them; check
  `git status` before your first commit to be sure.
- Check the feature CSV and any screenshots for real usernames,
  hostnames, and IP addresses from outside the lab. Lab addresses
  like `192.168.56.10` are fine to show; your home network's
  addresses are not needed.
- Remove any real password if one ever appeared in a command or
  screenshot. (It should not have — lab passwords only.)
- If you share a sample of log lines in the report, use a few lines
  with the fake username and lab IPs only.

What you *do* publish: the code, the report, the metrics file, the
chart, and — if you want — the labelled feature CSV, after the
checks above.

Next: `docs/04-features-and-model.md`.
