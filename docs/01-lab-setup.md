# 01 — Lab setup

Goal: two virtual machines that can talk to each other and to nothing
else, with SSH logging switched on and a way to capture packets.

## The two machines

| Machine | Role | Suggested OS |
| --- | --- | --- |
| Attacker VM | Sends the scan and failed logins | Kali Linux |
| Victim VM | Receives traffic, produces the logs | Ubuntu Server or Rocky Linux |

You already use Kali, Rocky, and VMware, so build on that. Modest
resources are fine: 2 CPU cores and 2–4 GB RAM each is plenty.

## Network: keep it isolated

1. In VMware, set both VMs' network adapter to **host-only**. This
   creates a private virtual network between your VMs and your host
   computer, with no route to your home network or the internet.
2. Give each VM an address on the same subnet, or note the addresses
   DHCP assigns. Example: Kali `192.168.56.10`, victim `192.168.56.20`.
   Your addresses will probably differ — record the real ones.
3. From Kali, confirm the victim answers:

   ```bash
   ping -c 4 <victim-ip>
   ```

   Replace `<victim-ip>` with the victim's actual address everywhere
   in these guides.

Why isolation matters: your scans and login attempts stay inside a
network you own. That is what makes this a lab exercise rather than
an attack on someone else's system.

## Victim: SSH server and logging

On Ubuntu:

```bash
sudo apt update
sudo apt install openssh-server
sudo systemctl enable --now ssh
```

On Rocky Linux:

```bash
sudo dnf install openssh-server
sudo systemctl enable --now sshd
```

Create one normal user account for your legitimate logins if you do
not already have one. Use a lab-only password you do not use anywhere
else.

Check that login attempts are being logged. On Ubuntu the file is
`/var/log/auth.log`; on Rocky it is `/var/log/secure`. Try one login
from Kali, then look at the last lines:

```bash
ssh <your-lab-user>@<victim-ip>
sudo tail -n 20 /var/log/auth.log    # Ubuntu
sudo tail -n 20 /var/log/secure      # Rocky
```

You should see an "Accepted password" line. Note: this starter kit's
parser expects the Ubuntu-style `auth.log` format. If you use Rocky,
copy `/var/log/secure` and give the copy the name `auth.log` — the
SSH lines inside follow the same pattern, so the parser reads them
the same way. Check a few lines yourself to confirm before relying
on it.

## Packet capture

Install `tshark` on the victim (or on Kali — capturing on the victim
shows exactly what arrived):

```bash
sudo apt install tshark     # Ubuntu
sudo dnf install wireshark-cli   # Rocky (provides tshark)
```

You will capture during the traffic sessions in
`docs/02-generate-traffic.md` and export the capture in
`docs/03-collect-logs.md`.

## Clocks

Labels depend on matching attack times to log minutes, so both VMs
must agree on the time. Check `date` on each VM. If they differ by
more than a few seconds, fix the time settings before you generate
any traffic — you have done NTP/Chrony work before, so this should
be familiar. Also decide now which timezone you will record times
in, and write it in your notes.

## Setup checklist

- [ ] Both VMs on host-only networking; ping works both ways
- [ ] SSH login from Kali to victim works with your lab user
- [ ] "Accepted password" line appears in the victim's auth log
- [ ] `tshark` installed and runs (`tshark --version`)
- [ ] VM clocks agree; timezone noted
- [ ] Real IP addresses written in your notes
