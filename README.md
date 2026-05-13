# 🛡️ AutoVulnScanner v2.0

**Automated Vulnerability Scanning System with Web Dashboard**

> Penetration Testing Project — B.Tech CSE (Cybersecurity)

---

## 📋 Problem Statement

*A company lacks continuous security monitoring. Design and implement an automated vulnerability scanning system that performs scheduled scans and generates periodic reports.*

## 🎯 What This Does

A real-time web-based vulnerability scanner with full GUI. You add target IPs (vulnerable machines), select scan type, click scan — it runs **real Nmap** and shows **real vulnerabilities** with CVSS scores, CVE IDs, and fixes.

**No fake data. No simulation. 100% real scanning.**

---

## ✨ Features

- 🌐 **Web Dashboard** — Browser-based GUI to manage everything
- 📡 **7 Scan Profiles** — Quick, Standard, Deep, Stealth, Vuln Scripts, SMB, Web
- 🔍 **Real Nmap Scanning** — Actual nmap runs under the hood
- 🐛 **CVE Detection** — Matches service banners against known vulnerability database
- ⚠️ **Dangerous Port Alerts** — Flags risky ports (Telnet, FTP, Redis, MongoDB, SMB etc.)
- 📜 **NSE Script Parsing** — Reads nmap vuln script output for confirmed CVEs
- ⏱️ **Scheduled Scans** — Recurring scans every N minutes/hours/days
- 📄 **HTML Reports** — Downloadable professional vulnerability reports
- 💾 **SQLite Database** — All data stored locally
- 📋 **Live Scan Logs** — Real-time nmap output visible in dashboard

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────┐
│              AutoVulnScanner v2.0                │
├─────────────────────────────────────────────────┤
│                                                 │
│  ┌────────┐   ┌────────┐   ┌────────────────┐  │
│  │ Flask  │──▶│  Nmap  │──▶│ Vuln Analysis  │  │
│  │ WebGUI │   │ Engine │   │ (CVE+Port chk) │  │
│  └────────┘   └────────┘   └───────┬────────┘  │
│      │                              │           │
│      ▼                              ▼           │
│  ┌────────┐                ┌────────────────┐   │
│  │ SQLite │◀───────────────│ HTML Reporter  │   │
│  └────────┘                └────────────────┘   │
│      │                                          │
│      ▼                                          │
│  ┌──────────────┐                               │
│  │ APScheduler  │ ← Automated periodic scans    │
│  └──────────────┘                               │
└─────────────────────────────────────────────────┘
```

---

## 📂 Project Structure

```
AutoVulnScanner/
├── app.py                 # Flask web app (all routes + dashboard)
├── requirements.txt       # Python dependencies
├── README.md
├── scanner/
│   ├── __init__.py
│   ├── db.py              # SQLite database (targets, scans, vulns)
│   └── engine.py          # Real nmap engine + vulnerability checks
└── data/                  # Auto-created (SQLite DB stored here)
```

---

## ⚙️ How to Download and Run

### Requirements

| Requirement | Details |
|------------|---------|
| **OS** | Linux (Tested on Parrot OS / Kali / Ubuntu) |
| **Python** | 3.8 or higher |
| **Nmap** | Must be installed |

### Step 1: Clone this repo

```bash
git clone https://github.com/nirajom/AutoVulnScanner.git
cd AutoVulnScanner
```

### Step 2: Setup virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### Step 3: Install Python dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Install Nmap (if not installed)

```bash
sudo apt install nmap -y
```

### Step 5: Create data folder

```bash
mkdir -p data
```

### Step 6: Run the app

```bash
python app.py
```

### Step 7: Open in browser

```
http://localhost:5000
```

> **For SYN scans / OS detection (needs root):**
> ```bash
> sudo $(which python) app.py
> ```

---

## 🚀 How to Use

### 1️⃣ Add Targets

Go to **Targets** tab → Enter name + IP of your vulnerable VM → Click **Add Target**

Example targets:
| Name | IP | Description |
|------|-----|-------------|
| Win7-Lab | 192.168.122.5 | Windows 7 SP1 (unpatched) |
| Metasploitable | 192.168.122.10 | Metasploitable 2 VM |
| DVWA-Server | 192.168.122.15 | Damn Vulnerable Web App |

### 2️⃣ Start a Scan

Go to **New Scan** tab → Select targets → Choose scan profile → Click **Start Scan**

### 3️⃣ View Results

Scan page shows:
- Live nmap logs in real-time
- Discovered open ports with service banners
- Vulnerabilities found with severity (CRITICAL / HIGH / MEDIUM / LOW)
- CVSS scores and CVE IDs
- Remediation steps for each finding

### 4️⃣ Download Report

Click **HTML Report** button on any completed scan → Opens a professional vulnerability report in browser → Save/Print as needed

### 5️⃣ Schedule Recurring Scans

Go to **Schedules** tab → Set:
- Schedule name (e.g., "Nightly Scan")
- Scan profile
- Interval (e.g., every 2 hours / every 1 day)
- Select targets

The system will automatically run scans at the configured interval.

---

## 📊 Scan Profiles

| Profile | What It Does | Nmap Arguments | Time |
|---------|-------------|-----------|------|
| **Quick** | Top 100 ports, fast discovery | `-sV -T4 --top-ports 100` | ~2 min |
| **Standard** | Ports 1-1024 + default scripts | `-sV -sC -T3 -p 1-1024` | ~10 min |
| **Deep** | All 65535 ports, OS detection | `-sV -sC -A -T2 -p-` | ~45 min |
| **Stealth** | SYN scan (needs root) | `-sS -sV -T2 --top-ports 1000` | ~15 min |
| **Vuln Scripts** | Nmap vuln CVE detection | `-sV --script=vuln --top-ports 200` | ~20 min |
| **SMB/Windows** | EternalBlue, SMB shares | `-sV -p 139,445 --script=smb-vuln*` | ~5 min |
| **Web Server** | HTTP enum, methods, headers | `-sV -p 80,443,8080 --script=http-*` | ~5 min |

---

## 🔍 How Vulnerability Detection Works

### Detection Methods

1. **Dangerous Port Mapping** — 25+ known risky ports are automatically flagged when found open. Examples:

   | Port | Service | Severity | Risk |
   |------|---------|----------|------|
   | 23 | Telnet | CRITICAL | All data in cleartext |
   | 445 | SMB | HIGH | EternalBlue / lateral movement |
   | 6379 | Redis | CRITICAL | Usually no authentication |
   | 27017 | MongoDB | CRITICAL | Usually no authentication |
   | 3389 | RDP | HIGH | BlueKeep / brute force |
   | 21 | FTP | HIGH | Credentials in cleartext |

2. **Banner Version Matching** — Service version strings are checked against a known CVE database:

   | Service | Vulnerable Version | CVE | Severity |
   |---------|-------------------|-----|----------|
   | Apache | 2.4.49 | CVE-2021-41773 | CRITICAL (RCE) |
   | vsftpd | 2.3.4 | CVE-2011-2523 | CRITICAL (Backdoor) |
   | OpenSSH | 7.x | CVE-2023-38408 | HIGH |
   | Samba | 3.x | CVE-2017-7494 | CRITICAL (SambaCry) |
   | MySQL | 5.5.x | CVE-2016-6662 | HIGH |
   | Windows SMB | 6.1 | CVE-2017-0144 | CRITICAL (EternalBlue) |

3. **NSE Script Analysis** — Nmap vulnerability scripts output is parsed. If script reports "VULNERABLE", it's flagged with extracted CVE IDs.

4. **CVSS Scoring** — Every finding gets a severity score on the 0.0–10.0 scale:
   - **CRITICAL** (9.0–10.0) — Immediate exploitation risk
   - **HIGH** (7.0–8.9) — Serious vulnerability
   - **MEDIUM** (4.0–6.9) — Moderate risk
   - **LOW** (0.1–3.9) — Minor issue

5. **Risk Calculation** — Overall risk per scan based on highest severity found across all hosts.

---

## 🧪 Recommended Lab Setup

### Vulnerable VMs for Testing

| VM | Download | Key Vulnerabilities |
|----|----------|-------------------|
| **Metasploitable 2** | [SourceForge](https://sourceforge.net/projects/metasploitable/) | vsftpd 2.3.4 backdoor, Samba RCE, MySQL, UnrealIRCd, open ports |
| **Windows 7 SP1** (unpatched) | Microsoft ISO | EternalBlue (MS17-010), RDP BlueKeep, SMB exposure |
| **DVWA** | [GitHub](https://github.com/digininja/DVWA) | SQL Injection, XSS, Command Injection, File Upload |
| **Kioptrix** | [VulnHub](https://www.vulnhub.com/entry/kioptrix-level-1-1,22/) | Apache, Samba, SSH, mod_ssl |
| **Mr Robot** | [VulnHub](https://www.vulnhub.com/entry/mr-robot-1,151/) | WordPress vulns, weak creds |

### Lab Network Setup (KVM/QEMU)

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  Parrot OS  │     │  Windows 7 VM    │     │ Metasploitable  │
│  (Scanner)  │────▶│  192.168.122.5   │     │ 192.168.122.10  │
│  Host       │     │  EternalBlue     │     │ vsftpd backdoor │
└─────────────┘     └──────────────────┘     └─────────────────┘
       │
       └──────────▶ Virtual Network: 192.168.122.0/24
```

---

## 🛠️ Tech Stack

| Technology | Purpose |
|-----------|---------|
| Python 3 | Core language |
| Flask | Web framework for dashboard |
| Nmap / python-nmap | Network scanning engine |
| SQLite | Local database for persistence |
| APScheduler | Background job scheduling |
| HTML / CSS / JavaScript | Dashboard UI and reports |

---

## 📸 Dashboard Pages

| Page | Description |
|------|-------------|
| **Dashboard** | Overview stats — total targets, scans, vulnerabilities by severity |
| **Targets** | Add/remove target IPs with names and descriptions |
| **New Scan** | Select targets + scan profile, launch real scan |
| **Scan History** | List of all past scans with status, risk level, vuln counts |
| **Scan Detail** | Live logs, open ports, vulnerability table, metadata |
| **Findings** | All vulnerabilities across all scans, sorted by CVSS |
| **Schedules** | Create/pause/delete recurring automated scans |
| **HTML Report** | Professional downloadable report per scan |

---

## ⚠️ Troubleshooting

### "Permission denied" on database

```bash
# If you ran with sudo before, fix ownership:
sudo chown -R $(whoami):$(whoami) data/
```

### "nmap not found"

```bash
sudo apt install nmap -y
```

### Scan stays "running" forever

- Check if nmap is installed: `which nmap`
- Check scan logs on the scan detail page
- Try a Quick scan first (faster, fewer ports)

### Need root for SYN scans

```bash
sudo chown -R $(whoami):$(whoami) data/
sudo $(which python) app.py
```

---

## 📚 References

- [Nmap Official Documentation](https://nmap.org/book/man.html)
- [NVD — National Vulnerability Database](https://nvd.nist.gov/)
- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [CVSS v3.1 Specification](https://www.first.org/cvss/)
- [python-nmap Library](https://pypi.org/project/python-nmap/)
- [Flask Documentation](https://flask.palletsprojects.com/)
- [APScheduler Documentation](https://apscheduler.readthedocs.io/)

---

## 👤 Author

**Niraj Om** — B.Tech CSE (Cybersecurity)  
GitHub: [@nirajom](https://github.com/nirajom)

---

*⚠️ Disclaimer: This tool is for educational and authorized penetration testing purposes only. Do not scan networks or systems without proper written authorization. Unauthorized scanning is illegal.*
