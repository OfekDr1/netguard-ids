# 🛡️ NetGuard IDS/IPS

A lightweight, containerized **Host-Based Network Intrusion Detection & Semi-Active Prevention System** written in Python using Scapy and Flask. Designed for Linux home servers and NAS environments with Human-in-the-Loop (HITL) containment via Telegram and a real-time Web Dashboard.

## ✨ Key Features

- **Multi-Window Port Scan Detection (`detector.py`)**:
  - **Fast SYN Scans**: Detects rapid horizontal/vertical port sweeps within a short sliding time window.
  - **Low-and-Slow Scans**: Tracks stealthy reconnaissance spread over extended windows (e.g., 1 hour).
  - **Stealth TCP Flag Analysis**: Identifies `FIN`, `Xmas` (`FIN+PSH+URG`), and `NULL` scans.
  - **Direction-Aware Filtering**: Automatically resolves host interface IPs to eliminate false positives from outbound container traffic.
- **Semi-Active IPS Containment (`blocker.py` & `tg_bot.py`)**:
  - **Human-in-the-Loop**: Sends real-time Telegram alerts with inline `Block IP` / `Ignore` buttons alongside one-click containment in the Web UI.
  - **Host Firewall Enforcement**: Applies `iptables` `INPUT DROP` rules with built-in CIDR/IP whitelist protection and persistent state restoration across reboots.
- **Least-Privilege Docker Architecture (`docker-compose.yml`)**:
  - `netguard-ids`: Runs with `network_mode: host` and scoped Linux capabilities (`NET_RAW`, `NET_ADMIN`) without full `privileged` mode.
  - `netguard-web`: Runs as an unprivileged container on port `5050` communicating via shared state volumes.

## 🚀 Quick Start

1. **Clone the repository and create your local config**:
   ```bash
   cp config.example.json config.json

```

2. **Create empty runtime state files**:
```bash
touch alerts.jsonl && echo "{}" > blocked_ips.json

```


3. **Build and start the stack**:
```bash
docker compose up -d --build

```


4. **Configure Telegram & Monitor**:
Open `http://<SERVER_IP>:5050` in your browser, click **Telegram Alerts**, enter your Bot Token and Chat ID, and send a test alert.
