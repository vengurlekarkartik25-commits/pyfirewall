# PyFirewall

A **stateful packet-filter firewall written in Python**, built as a cybersecurity portfolio project. It hooks into the Linux kernel's packet queue (NFQUEUE), evaluates every packet against a YAML rule set, tracks connections and TCP state, detects common network attacks, and bans offenders temporarily.

> **Lab tool, not a production firewall.** PyFirewall runs in userspace, so it is slower than `iptables`/`nftables` and has known limitations (see [Limitations](#limitations)). It was built to learn and demonstrate how firewalls work. Only run it, and only test attacks, on systems and networks you own.

## Table of contents

- [Features](#features)
- [How it works](#how-it-works)
- [Project structure](#project-structure)
- [Lab setup](#lab-setup)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Log format](#log-format)
- [Testing](#testing)
- [Results](#results)
- [MITRE ATT&CK mapping](#mitre-attck-mapping)
- [Limitations](#limitations)
- [Roadmap](#roadmap)

## Features

- **Rule engine:** match on protocol, source/destination IP (single address or CIDR) and source/destination port (single port or range). First match wins, with a configurable default policy (default deny).
- **YAML configuration:** rules live in a plain-text file, not in code.
- **Stateful inspection:**
  - Connection tracking by 5-tuple (source IP, destination IP, source port, destination port, protocol) so replies to outbound traffic are allowed.
  - TCP state machine (`SYN_SENT`, `SYN_RECV`, `ESTABLISHED`, `FIN_WAIT`) that rejects packets that do not fit the handshake, with per-state timeouts.
- **Detection and response:**
  - Port scan detection (many distinct ports from one source in a short window)
  - SYN flood detection (SYN rate per source IP)
  - SSH brute-force detection (new connection rate to port 22 per source IP)
  - Temporary bans that expire on their own
- **Two modes:** `monitor` (log what would happen, accept everything) and `enforce` (actually drop).
- **Structured logging:** one JSON line per decision, with the reason.
- **Fail-open design:** if the handler hits an internal error, the packet is accepted rather than cutting off the network. The iptables hook uses `--queue-bypass`, so traffic flows if the program is not running.
- **Tested:** 34 unit tests, with an injectable clock so time-based logic (timeouts, windows, bans) is tested without waiting.

## How it works

```
 packet arrives
      |
 iptables -j NFQUEUE  --->  main.py (Scapy parses the packet)
                                   |
                              engine.py  (Firewall.judge)
                                   |
   outbound (source is this machine)?
      yes -> allow and remember the connection
      no  -> inbound:
             1. admin IP?            -> allow (optional lockout protection)
             2. source banned?       -> drop
             3. TCP SYN?             -> run detectors, then rules; allowed SYNs start tracking
             4. other TCP packet?    -> allow only if it fits a tracked connection's state
             5. UDP/ICMP?            -> allow if reply to tracked traffic, else apply rules
                                   |
                         log decision (JSON), then accept or drop
```

Design choice: all decision logic works on plain Python dictionaries (`{"src", "dst", "proto", "sport", "dport", "flags"}`) and has no Linux dependency. Only `main.py` imports `netfilterqueue`, so everything else is unit-tested on any OS.

## Project structure

```
pyfirewall/
├── firewall/
│   ├── rules.py       Rule dataclass, matching, decide(), YAML loader
│   ├── conntrack.py   ConnTracker: 5-tuple replies for UDP/ICMP with timeouts
│   ├── tcpstate.py    TCPTracker: TCP handshake/close state machine
│   ├── detect.py      PortScanDetector, RateDetector, Blocklist
│   ├── engine.py      Firewall: combines rules, state, detection, bans
│   ├── logger.py      JSON-lines decision log
│   └── main.py        NFQUEUE handler and command-line interface (Linux only)
├── tests/             pytest unit tests
├── rules.yaml         Example rule set
├── conftest.py        Lets pytest import the package
└── docs/evidence/     Scan results and log summaries from lab tests
```

## Lab setup

Everything was built and tested in an isolated VirtualBox lab:

| Machine | Role | Notes |
|---|---|---|
| Ubuntu Server VM (`ubuntu-fw`) | Runs PyFirewall and the protected services | 1 GB RAM, 10 GB disk |
| Windows host | Attacker / admin workstation | nmap, ssh, Wireshark |

The VM has two adapters: NAT (internet for package installs) and Host-only (the private lab network, `192.168.56.0/24`). Host-only keeps the lab isolated from the real network.

## Installation

On the Linux machine that will run the firewall:

```bash
sudo apt update
sudo apt install -y python3-pip python3-venv iptables build-essential python3-dev libnetfilter-queue-dev

git clone https://github.com/vengurlekarkartik25-commits/pyfirewall.git
cd pyfirewall

python3 -m venv ~/fw-env
source ~/fw-env/bin/activate
pip install scapy NetfilterQueue pyyaml pytest
```

Requirements: Linux with netfilter queue support, Python 3.10+, root privileges to run the firewall.

## Configuration

Rules are read top to bottom and **the first match wins**. Anything that matches no rule gets the `default` action.

```yaml
default: drop

rules:
  - action: allow          # DHCP replies, so the VM keeps its address
    protocol: udp
    src_port: 67
    dst_port: 68

  - action: allow          # SSH from the lab network only
    protocol: tcp
    src_ip: 192.168.56.0/24
    dst_port: 22

  - action: allow
    protocol: tcp
    dst_port: 443

  - action: allow
    protocol: tcp
    dst_port: 80

  - action: allow
    protocol: icmp
```

Rule fields (all optional except `action`): `action` (`allow` or `drop`), `protocol` (`tcp`, `udp`, `icmp`), `src_ip`, `dst_ip` (address or CIDR), `src_port`, `dst_port` (number or range like `1000-2000`). Use spaces, never tabs, in YAML.

Detection thresholds (set in `firewall/engine.py`):

| Detector | Default | Meaning |
|---|---|---|
| Port scan | 10 ports / 10 s | 10 distinct destination ports from one source |
| SYN flood | 100 SYNs / 10 s | per source IP |
| SSH brute force | 5 new connections / 60 s | per source IP to port 22 |
| Ban duration | 300 s | temporary, expires automatically |

## Usage

**Start in monitor mode first.** It logs decisions but accepts every packet, so you cannot lock yourself out.

```bash
sudo ~/fw-env/bin/python -m firewall.main --mode monitor
```

Hook the traffic into the queue (in another terminal). `--queue-bypass` lets traffic through if the program is not running:

```bash
sudo iptables -I INPUT  -j NFQUEUE --queue-num 1 --queue-bypass
sudo iptables -I OUTPUT -j NFQUEUE --queue-num 1 --queue-bypass
```

Remove the hooks when finished:

```bash
sudo iptables -D INPUT  -j NFQUEUE --queue-num 1 --queue-bypass
sudo iptables -D OUTPUT -j NFQUEUE --queue-num 1 --queue-bypass
```

**Enforce mode** actually drops traffic. Take a VM snapshot first, and exempt your admin machine so you cannot lock yourself out of SSH:

```bash
sudo ~/fw-env/bin/python -m firewall.main --mode enforce --admin-ip 192.168.56.1
```

For a safe first run, add a dead-man's switch: `sudo timeout 150 ~/fw-env/bin/python -m firewall.main --mode enforce`. When the program exits, the bypass flag lets all traffic through again.

Command-line options:

| Option | Default | Description |
|---|---|---|
| `--mode` | `monitor` | `monitor` or `enforce` |
| `--rules` | `rules.yaml` | Path to the rule file |
| `--queue` | `1` | NFQUEUE number |
| `--log` | `firewall.log` | Log file path |
| `--local-ip` | `192.168.56.101`, `10.0.2.15` | This machine's addresses (repeatable). Set these to match your own host. |
| `--admin-ip` | none | Source IP exempt from filtering and detection |

## Log format

One JSON object per line:

```json
{"ts": "2026-12-10T11:41:51.256030+00:00", "src": "192.168.56.1", "dst": "192.168.56.101",
 "proto": "tcp", "sport": 49158, "dport": 37, "action": "drop", "rule": null,
 "reason": "port_scan", "mode": "enforce"}
```

`rule` is the index of the matching rule, or `null` when no rule applied. `reason` is one of: `outbound`, `reply`, `tracked`, `rule`, `default`, `admin`, `banned`, `invalid_state`, `port_scan`, `syn_flood`, `ssh_bruteforce`.

Summarize a log:

```bash
grep -o 'reason": "[a-z_]*' firewall.log | sort | uniq -c
```

## Testing

```bash
pip install pytest pyyaml
pytest -v
```

34 tests cover rule matching (CIDR, port ranges, first-match, default deny), the YAML loader, logging, connection tracking, the TCP state machine, the detectors and bans, and the combined engine. Time is injected through a fake clock, so timeout and window behavior is tested instantly.

## Results

Scans of ports 1-50 were run from the Windows host against the Ubuntu VM. Raw outputs, log summaries and the tcpdump diagnosis are in [`docs/evidence/scan-evidence.md`](docs/evidence/scan-evidence.md).

| Scenario | nmap result | Scan time | Firewall behavior |
|---|---|---|---|
| No firewall (`-sS`) | 49 closed, 1 open (22) | 3.12 s | n/a |
| Monitor mode (`-sT`)* | 49 filtered, 1 open (22) | 6.06 s | `port_scan` logged on the 10th distinct port; later packets logged as `banned` but still accepted |
| Enforce mode (`-sS`) | 49 filtered, 1 open (22) | 10.34 s | scan detected, source banned, remaining probes dropped |

\*Windows connect scans (`-sT`) misreport closed ports as filtered; see the diagnosis in the evidence file. Dropped probes get no reply, so nmap waits and retries, which is why the enforce-mode scan takes about three times as long as the baseline.

Enforce-mode log summary from one scan: `1 port_scan`, `96 banned`, `8 default`, `1 rule`, `17 outbound`, `52 invalid_state`.

Notes from the tests:
- nmap on Windows reported closed ports as `filtered` when using the connect scan (`-sT`). A packet capture (`tcpdump`) showed the VM returned the correct resets, so this was a client-side artifact. Use `-sS` from an administrator shell for accurate results.
- The 52 `invalid_state` entries are SSH sessions that were already open before the firewall started (see Limitations).

## MITRE ATT&CK mapping

| Detection | Technique |
|---|---|
| Port scan | T1046, Network Service Discovery |
| SSH brute force | T1110, Brute Force |
| SYN flood | T1498, Network Denial of Service |

## Limitations

This section is deliberate. A security tool should be clear about what it does not do.

- **Userspace performance:** every packet passes through a Python handler, so throughput is far below kernel firewalls. This is a learning tool, not a replacement for `nftables`.
- **Reactive detection:** detectors fire after a threshold. The first probes of a scan are evaluated individually, and one reaching an allowed port is not undone by a later ban.
- **Existing connections:** sessions opened before the firewall starts have no tracked handshake and are dropped as `invalid_state` in enforce mode. Use `--admin-ip` or start the firewall before opening sessions. A fix would be to import the kernel's existing connection table at startup.
- **ICMP tracking is coarse:** replies are matched on addresses only, without the ICMP type and ID, so an unsolicited echo request can look like a reply shortly after the host pinged the same address.
- **No fragment reassembly, no IPv6, no payload inspection.** Only the IPv4 TCP/UDP/ICMP headers are used.
- **IP spoofing and ban evasion:** bans are by source IP, so an attacker who rotates or spoofs addresses can avoid them, and spoofing could be used to get a legitimate address banned.
- **In-memory state:** tracking tables and bans are lost when the program restarts.
- **Verbose logging:** every banned packet is logged individually, which can grow quickly under a flood.

## Roadmap

- [x] Rule engine with YAML config and tests
- [x] Connection tracking and TCP state machine
- [x] Port scan, SYN flood and SSH brute-force detection with expiring bans
- [x] NFQUEUE integration with monitor and enforce modes
- [x] Lab validation with nmap (port scan)
- [ ] Web dashboard (allowed vs blocked, top banned IPs, alerts)
- [ ] Lab validation for SSH brute force and SYN flood (`hping3`)
- [ ] Throughput and latency benchmark with `iperf3` against plain `iptables`
- [ ] Import existing connections at startup
- [ ] Hot-reload of rules and a small CLI (`fwctl`)
- [ ] Demo video and architecture diagram

## Responsible use

This project is for education and for use on your own systems. Do not scan, flood, or attack networks or machines you do not own or have written permission to test.

## License

Released under the MIT License. See [LICENSE](LICENSE).
