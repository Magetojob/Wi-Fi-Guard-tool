# Wi-Fi Guard Tool

A local Windows network and host security audit tool with CLI snapshot/baseline diffing, PDF reporting, and an optional loopback-only Flask web dashboard (`127.0.0.1:5000`).

## Features

- **Wi-Fi & Network Posture:** Checks active WLAN interface details (`SSID`, `BSSID`, `Authentication`, `Cipher`, `Signal`), nearby SSIDs/BSSIDs, default gateway MAC address, and interface IP/DNS configuration.
- **ARP & Anomaly Checks:** Detects duplicate IP-to-MAC or multi-IP MAC mappings (ignoring normal broadcast traffic) while flagging open/weak Wi-Fi security and disabled Windows Firewall profiles.
- **Socket, Process & Signature Inspection:** Lists wildcard listening sockets (`0.0.0.0` / `[::]`), active external and LAN TCP connections, mapped process names/PIDs, associated Windows services, and `Authenticode` signature status.
- **Host Hardening Checks:** Inspects active SMB shares, custom `hosts` file entries, running Windows services (including risky remote services and non-standard paths), and recent DNS client cache entries.
- **Baselines, PDF Export & Local Dashboard:** Saves JSON baselines, compares changes across runs, generates `wifi_snapshot.pdf` via `fpdf2`, and provides a local browser dashboard on `http://127.0.0.1:5000`.

## Prerequisites

- **OS:** Windows (uses `netsh`, `arp`, `route`, `netstat`, and PowerShell CIM/NetSecurity/SmbShare commands)
- **Python:** Python 3.10+
- **Dependencies:**
  ```bash
  pip install fpdf2 flask
  ```

## CLI Commands

Run from your project directory:

```bash
# Standard scan (compares against baseline.json if present, updates baseline.json, writes wifi_snapshot.pdf)
python wifi_guard.py

# Save to a custom baseline file and custom PDF filename
python wifi_guard.py --save-baseline custom_base.json --pdf report.pdf

# Compare against an existing baseline file
python wifi_guard.py --compare-baseline custom_base.json

# Run a scan without comparing against a baseline
python wifi_guard.py --no-compare
```

## Local Web Dashboard (`127.0.0.1:5000`)

Start the local web UI without exposing host telemetry to the public network:

```bash
python wifi_web.py
```

Then open `http://127.0.0.1:5000` in your browser to trigger scans, browse saved JSON snapshots under `history/`, and download `wifi_snapshot.pdf`.

## Limitations & Scope

- This tool provides point-in-time host and network snapshots—not continuous inline packet capture or intrusion prevention.
- Open Wi-Fi networks and captive portals remain untrusted even when local host checks report no anomalies; use HTTPS, Secure DNS, or a VPN for sensitive traffic.
- Do not bind `wifi_web.py` to `0.0.0.0` or expose it publicly.

