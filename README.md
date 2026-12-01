# Multi-Threaded Port Scanner & Banner Grabber

[![CI](https://github.com/Olasunkanmi975/threaded-port-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Olasunkanmi975/threaded-port-scanner/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib)-10B981?style=flat-square)](https://docs.python.org/3/library/)
[![Reports](https://img.shields.io/badge/Export-JSON%20%7C%20CSV-0EA5E9?style=flat-square)](#)

A high-throughput, zero-dependency concurrent TCP socket scanner built in Python (`ThreadPoolExecutor`) that probes hosts and IPv4 CIDR subnets for exposed ports, grabs service banners to fingerprint software versions, and outputs structured timestamped audit reports.

![Multi-Threaded Port Scanner Demo](docs/demo.svg)

> **Responsible Use Notice**: Only scan hosts, networks, and lab environments that you own or have explicit written authorization to assess.

---

## Key Capabilities

- **Concurrent Multi-Threaded Scanning**: Uses `concurrent.futures.ThreadPoolExecutor` to probe `1,000+` ports across single hosts or IPv4 CIDR blocks (`192.168.1.0/24`) in seconds.
- **Service Fingerprinting & Banner Grabbing**: Identifies common network services (`SSH`, `HTTP/HTTPS`, `FTP`, `SMTP`, `MySQL`, `PostgreSQL`, `Redis`, `SMB`, `RDP`, `MongoDB`) using passive reads and protocol-aware active probes.
- **Contextual Hardening Advisories**: Annotates open ports with actionable defensive exposure notes (e.g., cleartext credential risks, WAN exposure warnings).
- **Machine-Readable Audit Exports**: Outputs clean aligned terminal tables alongside `--json` and `--csv` exports with UTC timestamps and per-port latency measurements.

---

## Quick Start

```bash
git clone https://github.com/Olasunkanmi975/threaded-port-scanner.git
cd threaded-port-scanner

# Scan common ports on localhost
python port_scanner.py 127.0.0.1 -p common

# Scan top 1,000 ports with 150 threads and export JSON + CSV audit reports
python port_scanner.py 127.0.0.1 -p top1000 -t 150 --json audit.json --csv audit.csv

# Scan custom port ranges across an authorized lab subnet
python port_scanner.py 192.168.56.0/28 -p 21-25,80,443,3306,8080 --timeout 0.4
```

---

## Sample Output

```text
============================================================================================
 Multi-Threaded Port Scanner & Banner Grabber — Abubakar O. Kamarudeen
 Started : 2026-12-01T10:17:12.120577+00:00
 Targets : 127.0.0.1 (1 host(s))
 Scope   : 20 TCP port(s)/host | Elapsed: 0.54s
============================================================================================
HOST             PORT      SERVICE      LATENCY   BANNER
--------------------------------------------------------------------------------------------
127.0.0.1        445/tcp   SMB          0.6ms     (no banner)
    -> Note: High-value lateral movement target — never expose to WAN
--------------------------------------------------------------------------------------------
[*] Audit complete. Open ports discovered: 1
```

---

## Running Tests

The unit test suite spins up an isolated localhost mock SSH banner service on an ephemeral port (no external targets contacted):

```bash
python -m unittest discover -s tests -v
```

---

## Author

**Abubakar Olasunkanmi Kamarudeen** — Final-Year B.Sc. Cybersecurity Student, AI Engineer & IT Support Specialist  
[Portfolio](https://cybersec-portfolio-olive.vercel.app) · [LinkedIn](https://www.linkedin.com/in/abubakar-kamarudeen-91b06038a/) · [TryHackMe](https://tryhackme.com/p/kamzentertainer)
