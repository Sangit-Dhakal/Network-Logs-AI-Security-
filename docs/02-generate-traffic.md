# 02 — Generate traffic

Goal: logs that contain believable normal activity plus two clearly
marked attacks. The model learns "normal" from the first kind and is
tested on whether it flags the second.

**Safety rule again, because this is the session it applies to:**
every command below targets your own victim VM on your isolated
host-only network. Nothing here is ever run against a system you do
not own.

## Before you start: keep a lab notebook

Create a plain text file (keep it with the project) and record, for
every activity: date, start time, end time, what you did, from which
machine. These times become your labels later. Without them, you
cannot say which minutes were attacks, and the project falls apart.

Also start a packet capture on the victim before each traffic
session and stop it after, so the capture covers the same window as
the logs:

```bash
sudo tshark -i <interface> -w capture.pcap
```

Replace `<interface>` with the victim's network interface (check
with `ip a`; often `ens33` or `eth0`). Press Ctrl+C to stop. Give
each capture a dated name, for example `capture-2026-12-22-a.pcap`.

## Normal traffic (spread over a few sessions)

Normal activity should vary a little, the way real use does. If every
normal minute looks identical, the model learns a pattern that does
not exist outside your lab. Across two or three sittings, mix in:

- **SSH logins:** log in from Kali, run a few harmless commands
  (`whoami`, `ls`, `df -h`), log out. Repeat at irregular intervals.
- **Ping:** `ping -c 10 <victim-ip>` from Kali.
- **DNS lookups:** on the victim, `dig` or `nslookup` a few names.
  (On a host-only network with no internet these may fail — that is
  fine; the lookup attempts still generate traffic. Note it in your
  notebook.)
- **Web requests:** start a simple page on the victim if you like
  (`python3 -m http.server 8000` in a folder with a test file), then
  `curl http://<victim-ip>:8000/` from Kali a few times.
- **File transfer:** copy a small file with `scp` in both directions.
- **One or two honest typos:** mistype your lab password once, then
  log in correctly. Real logs contain occasional single failures,
  and the model should learn that one failure is not an attack.

Aim for at least 60–100 minutes of normal activity in total, so you
have enough normal windows to train on. Short sessions on different
days are better than one long identical session.

## Attack 1: Nmap port scan (own victim VM only)

From Kali, note the exact start time, then scan the victim:

```bash
nmap -sV -p 1-1000 <victim-ip>
```

Note the end time when it finishes. A scan touches many ports in a
short window, which is exactly what the `unique_dst_ports` feature
is designed to catch. You may repeat the scan once or twice in
separate sittings with slightly different options (for example
`-sS` if you have the permissions, or a smaller port range) so the
attack windows are not all identical.

## Attack 2: limited failed SSH logins (own victim VM only)

From Kali, attempt to log in as a **fake username** that does not
exist on the victim, with wrong passwords, a limited number of
times — around 15–30 attempts inside a minute or two is enough to
create a clear signal. For example, repeat:

```bash
ssh fakeuser@<victim-ip>
```

and type a wrong password each time, or use a short loop with
`sshpass` and a made-up password if you have it installed. Keep it
small and manual: you are creating a log pattern to detect, not
trying to actually break in. Never use a real password, and never
use a real person's username.

Note the exact start and end times.

## After each session

- [ ] Notebook updated with start/end times for every activity
- [ ] Capture stopped and file named with the date
- [ ] Quick look at the victim's auth log to confirm the expected
      "Accepted" / "Failed" lines are there

Next: `docs/03-collect-logs.md`.
