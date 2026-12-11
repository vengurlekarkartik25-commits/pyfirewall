# PyFirewall: Scan Evidence

All tests were run in an isolated VirtualBox lab (host-only network `192.168.56.0/24`). The attacker is the Windows host (`192.168.56.1`, nmap 7.80). The target and firewall is an Ubuntu Server VM (`192.168.56.101`). Only systems I own were tested.

## Summary

| # | Scenario | Command | Result | Scan time |
|---|---|---|---|---|
| 1 | No firewall | `nmap -sS -p 1-50` (administrator) | 49 closed, 1 open (22) | 3.12 s |
| 2 | Monitor mode | `nmap -sT -p 1-50` | 49 filtered*, 1 open (22) | 6.06 s |
| 3 | Enforce mode | `nmap -sS -p 1-50` (administrator) | 49 filtered, 1 open (22), attacker banned | 10.34 s |

\*In test 2 the filtered result comes from a Windows connect-scan artifact, not the firewall. See test 4.

Dropped probes get no reply, so nmap waits and retries. That is why the enforce scan takes more than three times as long as the baseline.

---

## 1. Baseline: no firewall running

Date: 2026-12-11. Command run from an administrator PowerShell.

```
nmap -sS -p 1-50 192.168.56.101

Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-11 15:49 India Standard Time
Nmap scan report for 192.168.56.101
Host is up (0.0022s latency).
Not shown: 49 closed ports
PORT   STATE SERVICE
22/tcp open  ssh
MAC Address: 08:00:27:5C:AE:D5 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 3.12 seconds
```

Closed ports answer with a TCP reset, so nmap reports them as `closed`.

---

## 2. Monitor mode (log only, all traffic accepted)

Firewall started with `--mode monitor`. NFQUEUE hooks on INPUT and OUTPUT.

```
nmap -sT -p 1-50 192.168.56.101

Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-10 16:32 India Standard Time
Nmap scan report for 192.168.56.101
Host is up (0.0053s latency).
Not shown: 49 filtered ports
PORT   STATE SERVICE
22/tcp open  ssh
MAC Address: 08:00:27:5C:AE:D5 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 6.06 seconds
```

Firewall log for this scan (excerpt). The detector fired when the scan reached its 10th distinct port, and later packets from the same source were marked `banned`. In monitor mode these decisions are logged but the packets are still accepted.

```
{"ts": "2026-12-10T11:02:16.976737+00:00", "src": "192.168.56.1", "dst": "192.168.56.101", "proto": "tcp", "sport": 26020, "dport": 35, "action": "drop", "rule": null, "reason": "port_scan", "mode": "monitor"}
{"ts": "2026-12-10T11:02:16.977167+00:00", "src": "192.168.56.1", "dst": "192.168.56.101", "proto": "tcp", "sport": 26021, "dport": 7, "action": "drop", "rule": null, "reason": "banned", "mode": "monitor"}
{"ts": "2026-12-10T11:02:17.076844+00:00", "src": "192.168.56.1", "dst": "192.168.56.101", "proto": "tcp", "sport": 26022, "dport": 22, "action": "drop", "rule": null, "reason": "banned", "mode": "monitor"}
```

Monitor-mode log totals for the session: 227 `invalid_state` (SSH sessions opened before the firewall started), 231 `outbound`, 7 `reply`, 1 `rule`.

Packet counters from `nft list ruleset` after the session confirmed the pipeline handled real traffic: 623 packets on INPUT and 504 on OUTPUT passed through the queue.

---

## 3. Enforce mode (packets actually dropped)

Firewall started with `--mode enforce` under `timeout 150`. The hooks were inserted with `--queue-bypass` and removed automatically after 120 seconds.

```
nmap -sS -p 1-50 192.168.56.101

Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-10 17:12 India Standard Time
Nmap scan report for 192.168.56.101
Host is up (0.0018s latency).
Not shown: 49 filtered ports
PORT   STATE SERVICE
22/tcp open  ssh
MAC Address: 08:00:27:5C:AE:D5 (Oracle VirtualBox virtual NIC)

Nmap done: 1 IP address (1 host up) scanned in 10.34 seconds
```

Firewall log summary for this scan:

```
grep -o 'reason": "[a-z_]*' firewall.log | sort | uniq -c

     96 reason": "banned
      8 reason": "default
     52 reason": "invalid_state
     17 reason": "outbound
      1 reason": "port_scan
      1 reason": "rule
```

How the numbers fit together:

- 8 probes hit ports with no allow rule and were dropped by the default policy.
- 1 probe matched an allow rule (the SSH rule), which is why port 22 still shows open.
- The 10th distinct port triggered `port_scan` (log excerpt below), and the source was banned for 300 seconds.
- The 96 `banned` entries are the remaining probes and nmap's retries, all dropped.
- The 52 `invalid_state` entries are SSH sessions that were already open before the firewall started. Their handshakes were never seen, so enforce mode dropped them.

```
{"ts": "2026-12-10T11:41:51.256030+00:00", "src": "192.168.56.1", "dst": "192.168.56.101", "proto": "tcp", "sport": 49158, "dport": 37, "action": "drop", "rule": null, "reason": "port_scan", "mode": "enforce"}
```

After the timeout the firewall exited and the hooks were removed. `sudo nft list ruleset` showed empty chains with `policy accept`.

---

## 4. Diagnosis: why a scan with no firewall once showed "filtered"

While investigating the filtered results, a non-administrator connect scan against a VM with no firewall hooks active still reported a filtered port.

```
nmap -sT -p 80,81 192.168.56.101

PORT   STATE    SERVICE
80/tcp open     http
81/tcp filtered hosts2-ns
```

`tcpdump` on the VM (`sudo tcpdump -ni enp0s8 'tcp port 81'`) showed the probe arriving and the VM replying with a reset within about a millisecond, which is correct behavior for a closed port:

```
11:15:53.413598 IP 192.168.56.1.13268 > 192.168.56.101.81: Flags [S], seq 3037979130, win 65535, ...
11:15:53.415016 IP 192.168.56.101.81 > 192.168.56.1.13268: Flags [R.], seq 0, ack 3037979131, win 0, length 0
11:15:54.524295 IP 192.168.56.1.13269 > 192.168.56.101.81: Flags [S], seq 2492650775, win 65535, ...
11:15:54.524357 IP 192.168.56.101.81 > 192.168.56.1.13269: Flags [R.], seq 0, ack 2492650776, win 0, length 0
```

Re-running the scan as a SYN scan from an administrator shell gave the correct result:

```
nmap -sS -p 81 192.168.56.101

PORT   STATE  SERVICE
81/tcp closed hosts2-ns
```

Also checked: `ufw status` was `inactive`, and `nft list ruleset` showed only the two NFQUEUE hooks (when active) with `policy accept`, so nothing else on the VM was filtering.

Conclusion: the "filtered" readings in the non-administrator `-sT` scans are a client-side artifact of nmap 7.80 connect scans on Windows, not a property of the VM or the firewall. Use `-sS` from an administrator shell for accurate results.

---

## Known limitations seen in these tests

- **Reactive detection:** the first 9 probes were judged individually before the 10th tripped the detector. One probe reached an allowed port, so port 22 still shows open.
- **Existing connections:** sessions opened before the firewall started are dropped as `invalid_state` in enforce mode. Use `--admin-ip` for the administrator machine, or start the firewall before opening sessions.
- **Log volume:** every banned packet is logged individually (96 lines for one 50-port scan).
