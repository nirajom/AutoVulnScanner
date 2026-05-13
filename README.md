# 🛡️ AutoVulnScanner v2.0

**Automated Vulnerability Scanning System — Web Dashboard**  
B.Tech CSE — Penetration Testing Project — LPU

## What This Does

Real-time web-based vulnerability scanner with a full GUI dashboard. You add targets (IPs of vulnerable VMs), select scan type, hit scan — it runs **actual nmap** and shows **real vulnerabilities** found on your network.

**No fake data. No demo mode. Everything is real.**

## Features

- **Web Dashboard** — Add targets, launch scans, view results — all from browser
- **7 Scan Profiles** — Quick, Standard, Deep, Stealth, Vuln Scripts, SMB-specific, Web-specific
- **Real Nmap Scanning** — python-nmap runs actual nmap under the hood
- **Vulnerability Analysis** — Matches service banners against known CVE database
- **Dangerous Port Detection** — Flags risky open services (Telnet, FTP, Redis, MongoDB etc.)
- **NSE Script Integration** — Parses nmap vuln scripts for confirmed CVEs
- **Scheduled Scans** — Set interval-based recurring scans (every N minutes/hours/days)
- **HTML Reports** — Generate downloadable vulnerability reports per scan
- **SQLite Database** — All data persisted locally
- **Scan Logs** — Real-time nmap output captured per scan

## Quick Start

```bash
# 1. Extract and enter project
tar xzf AutoVulnScanner_v2.tar.gz
cd AutoVulnScanner

# 2. Create virtual environment
python3 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Make sure nmap is installed
sudo apt install nmap -y

# 5. Launch dashboard
sudo $(which python) app.py

# 6. Open browser
# http://localhost:5000
```

## Usage Flow

1. **Add Targets** → Go to "Targets" tab → Enter name + IP of your vulnerable VMs
2. **New Scan** → Go to "New Scan" → Select targets + scan profile → Hit "Start Scan"
3. **View Results** → Scan detail page shows all found vulns, open ports, logs
4. **HTML Report** → Click "HTML Report" button on any completed scan
5. **Schedule** → Go to "Schedules" → Set recurring scans

## Scan Profiles

| Profile | What It Does | Best For |
|---------|-------------|----------|
| Quick | Top 100 ports + version detect | Fast check |
| Standard | Ports 1-1024 + scripts | Daily scans |
| Deep | All 65535 ports + OS detect | Weekly audit |
| Stealth | SYN scan (needs root) | Evasion testing |
| Vuln Scripts | nmap --script=vuln | CVE detection |
| SMB/Windows | SMB vulns + EternalBlue | Windows VMs |
| Web Server | HTTP enum + methods | Web servers |

## Suggested Lab Targets

- **Metasploitable 2** — Tons of vulns (vsftpd backdoor, Samba, MySQL, etc.)
- **Windows 7 SP1** (no patches) — EternalBlue (MS17-010)
- **DVWA** — Damn Vulnerable Web Application
- **VulnHub VMs** — Download from vulnhub.com

## Requirements

- Python 3.8+
- nmap (`sudo apt install nmap`)
- Flask, python-nmap, apscheduler, pyyaml (in requirements.txt)
- Root/sudo for SYN scans and some nmap features

## Project Structure

```
AutoVulnScanner/
├── app.py              # Flask web app (all routes + GUI)
├── requirements.txt    # Python dependencies
├── scanner/
│   ├── __init__.py
│   ├── db.py           # SQLite database (targets, scans, vulns, schedules)
│   └── engine.py       # Real nmap scanning engine + vuln analysis
└── data/
    └── scanner.db      # Created automatically (SQLite)
```
