"""
Scan Engine - Real Nmap scanning with vulnerability analysis.
NO fake data. Everything comes from actual network scans.
"""

import nmap
import json
import threading
from datetime import datetime
from . import db

# ─── Scan Profiles ───
SCAN_PROFILES = {
    "quick": {
        "label": "Quick Discovery",
        "args": "-sV -T4 --top-ports 100 --open",
        "desc": "Fast scan of top 100 ports with version detection"
    },
    "standard": {
        "label": "Standard Scan",
        "args": "-sV -sC -T3 -p 1-1024 --open",
        "desc": "Service detection + default scripts on common ports"
    },
    "deep": {
        "label": "Deep Comprehensive",
        "args": "-sV -sC -A -T2 -p- --open",
        "desc": "Full port range, OS detection, traceroute, all scripts"
    },
    "stealth": {
        "label": "Stealth SYN",
        "args": "-sS -sV -T2 --top-ports 1000 --open",
        "desc": "SYN scan (requires root), top 1000 ports"
    },
    "vuln": {
        "label": "Vulnerability Scripts",
        "args": "-sV --script=vuln -T3 --top-ports 200 --open",
        "desc": "Nmap vuln scripts - detects known CVEs directly"
    },
    "smb": {
        "label": "SMB/Windows Specific",
        "args": "-sV -p 139,445,135,3389 --script=smb-vuln*,smb-os-discovery,smb-enum-shares --open",
        "desc": "Windows SMB focus - EternalBlue, shares, OS detection"
    },
    "web": {
        "label": "Web Server Scan",
        "args": "-sV -p 80,443,8080,8443,8000,3000 --script=http-title,http-server-header,http-methods,http-enum --open",
        "desc": "Web services focus - HTTP methods, directories, headers"
    }
}

# ─── Known Vulnerable Versions ───
VULN_DB = {
    "ssh": [
        {"match": "OpenSSH 6.", "sev": "CRITICAL", "cvss": 9.0, "title": "OpenSSH 6.x - Multiple Critical Vulns", "cves": ["CVE-2016-20012"], "fix": "Upgrade to OpenSSH 9.x+"},
        {"match": "OpenSSH 7.", "sev": "HIGH", "cvss": 7.5, "title": "OpenSSH 7.x - PKCS#11 Vulnerability", "cves": ["CVE-2023-38408"], "fix": "Upgrade to OpenSSH 9.x+"},
        {"match": "OpenSSH 8.0", "sev": "MEDIUM", "cvss": 5.5, "title": "OpenSSH 8.0 - Outdated Version", "cves": [], "fix": "Upgrade to OpenSSH 9.x+"},
    ],
    "http": [
        {"match": "Apache/2.4.49", "sev": "CRITICAL", "cvss": 9.8, "title": "Apache 2.4.49 - Path Traversal RCE", "cves": ["CVE-2021-41773","CVE-2021-42013"], "fix": "Upgrade to Apache 2.4.58+"},
        {"match": "Apache/2.4.50", "sev": "CRITICAL", "cvss": 9.8, "title": "Apache 2.4.50 - Incomplete Fix", "cves": ["CVE-2021-42013"], "fix": "Upgrade to Apache 2.4.58+"},
        {"match": "nginx/1.18", "sev": "MEDIUM", "cvss": 5.0, "title": "Nginx 1.18 - DNS Resolver Vuln", "cves": ["CVE-2021-23017"], "fix": "Upgrade to Nginx 1.24+"},
        {"match": "Microsoft-IIS/6", "sev": "CRITICAL", "cvss": 9.0, "title": "IIS 6.0 - Multiple RCE", "cves": ["CVE-2017-7269"], "fix": "Upgrade to IIS 10+"},
        {"match": "Microsoft-IIS/7", "sev": "HIGH", "cvss": 7.5, "title": "IIS 7.x - WebDAV Overflow", "cves": ["CVE-2017-7269"], "fix": "Upgrade to IIS 10+"},
    ],
    "ftp": [
        {"match": "vsftpd 2.3.4", "sev": "CRITICAL", "cvss": 10.0, "title": "vsftpd 2.3.4 Backdoor", "cves": ["CVE-2011-2523"], "fix": "Upgrade to vsftpd 3.x+"},
        {"match": "ProFTPD 1.3.3", "sev": "CRITICAL", "cvss": 9.0, "title": "ProFTPD 1.3.3 - Buffer Overflow", "cves": ["CVE-2010-4221"], "fix": "Upgrade to ProFTPD 1.3.8+"},
        {"match": "ProFTPD 1.3.5", "sev": "HIGH", "cvss": 7.5, "title": "ProFTPD 1.3.5 - mod_copy RCE", "cves": ["CVE-2015-3306"], "fix": "Upgrade to ProFTPD 1.3.8+"},
    ],
    "mysql": [
        {"match": "MySQL 5.5.", "sev": "HIGH", "cvss": 7.5, "title": "MySQL 5.5 - Remote Root Execution", "cves": ["CVE-2016-6662"], "fix": "Upgrade to MySQL 8.0+"},
        {"match": "MySQL 5.0.", "sev": "CRITICAL", "cvss": 9.0, "title": "MySQL 5.0 - Multiple Critical Vulns", "cves": ["CVE-2012-2122"], "fix": "Upgrade to MySQL 8.0+"},
        {"match": "MariaDB 5.", "sev": "HIGH", "cvss": 7.0, "title": "MariaDB 5.x - Outdated", "cves": [], "fix": "Upgrade to MariaDB 10.11+"},
    ],
    "smb": [
        {"match": "Samba 3.", "sev": "CRITICAL", "cvss": 9.8, "title": "Samba 3.x - SambaCry RCE", "cves": ["CVE-2017-7494"], "fix": "Upgrade to Samba 4.15+"},
        {"match": "Windows 6.1", "sev": "CRITICAL", "cvss": 9.8, "title": "EternalBlue (MS17-010)", "cves": ["CVE-2017-0144"], "fix": "Apply MS17-010 patch. Disable SMBv1."},
        {"match": "Windows 5.1", "sev": "CRITICAL", "cvss": 10.0, "title": "Windows XP SMB - Multiple RCE", "cves": ["CVE-2017-0144","CVE-2008-4250"], "fix": "Decommission Windows XP immediately."},
    ],
    "general": [
        {"match": "Redis", "sev": "HIGH", "cvss": 8.0, "title": "Redis Service Exposed", "cves": [], "fix": "Enable AUTH. Bind to 127.0.0.1."},
        {"match": "MongoDB", "sev": "HIGH", "cvss": 8.0, "title": "MongoDB Exposed", "cves": [], "fix": "Enable auth. Bind to 127.0.0.1."},
        {"match": "Elasticsearch", "sev": "HIGH", "cvss": 7.5, "title": "Elasticsearch Exposed", "cves": [], "fix": "Enable X-Pack security."},
    ]
}

# ─── Dangerous Ports ───
DANGEROUS_PORTS = {
    21:    ("FTP", "HIGH", 7.0, "FTP transmits credentials in cleartext", "Use SFTP/SCP instead"),
    23:    ("Telnet", "CRITICAL", 9.0, "Telnet transmits ALL data in cleartext", "Disable Telnet. Use SSH."),
    25:    ("SMTP", "LOW", 3.0, "SMTP relay may be open", "Restrict SMTP relay"),
    69:    ("TFTP", "MEDIUM", 5.0, "No authentication mechanism", "Disable if not needed"),
    111:   ("RPCBind", "MEDIUM", 5.0, "RPC info disclosure", "Restrict with firewall"),
    135:   ("MSRPC", "MEDIUM", 5.0, "DCOM attack surface", "Restrict with firewall"),
    139:   ("NetBIOS", "HIGH", 7.0, "Information disclosure + relay attacks", "Disable NetBIOS over TCP/IP"),
    445:   ("SMB", "HIGH", 7.5, "Lateral movement risk (EternalBlue etc.)", "Restrict SMB. Disable SMBv1."),
    512:   ("rexec", "CRITICAL", 9.5, "Remote execution - no encryption", "Disable immediately"),
    513:   ("rlogin", "CRITICAL", 9.5, "Remote login - cleartext auth", "Disable. Use SSH."),
    514:   ("rsh", "CRITICAL", 9.5, "Remote shell - no auth", "Disable immediately"),
    1099:  ("Java RMI", "HIGH", 8.0, "Java deserialization attacks", "Restrict access"),
    1433:  ("MSSQL", "MEDIUM", 6.0, "Database exposed", "Restrict to app servers only"),
    1524:  ("Ingreslock/Backdoor", "CRITICAL", 10.0, "Known backdoor port", "Investigate immediately"),
    2049:  ("NFS", "HIGH", 7.0, "Unauthorized file access", "Restrict NFS exports"),
    3306:  ("MySQL", "MEDIUM", 5.5, "Database exposed", "Restrict to app servers"),
    3389:  ("RDP", "HIGH", 7.5, "BlueKeep / brute force risk", "Use VPN. Enable NLA."),
    5432:  ("PostgreSQL", "MEDIUM", 5.5, "Database exposed", "Restrict to app servers"),
    5900:  ("VNC", "HIGH", 7.5, "Weak/no auth common", "Disable or restrict via VPN"),
    6379:  ("Redis", "CRITICAL", 9.0, "Usually no auth - full data access", "Enable AUTH. Bind localhost."),
    6667:  ("IRC", "MEDIUM", 5.0, "IRC may indicate botnet/backdoor", "Investigate and disable"),
    8009:  ("AJP", "HIGH", 8.0, "Ghostcat vulnerability", "Disable AJP or restrict"),
    8180:  ("Tomcat", "MEDIUM", 6.0, "Tomcat manager may be exposed", "Restrict manager access"),
    27017: ("MongoDB", "CRITICAL", 9.0, "Usually no auth", "Enable auth. Bind localhost."),
}


def run_scan(scan_id):
    """Run a real nmap scan in a background thread."""
    thread = threading.Thread(target=_execute_scan, args=(scan_id,), daemon=True)
    thread.start()
    return thread


def _execute_scan(scan_id):
    """Actual scan execution - runs nmap, parses results, stores in DB."""
    scan = db.get_scan(scan_id)
    if not scan:
        return

    target_ids = json.loads(scan['target_ids'])
    scan_type = scan['scan_type']
    profile = SCAN_PROFILES.get(scan_type, SCAN_PROFILES['standard'])

    # Collect target IPs
    targets = []
    for tid in target_ids:
        t = db.get_target(tid)
        if t:
            targets.append(t['ip'])

    if not targets:
        db.update_scan_status(scan_id, 'failed')
        db.add_log(scan_id, "No valid targets found", "ERROR")
        return

    target_str = " ".join(targets)
    nmap_args = profile['args']

    # Update status to running
    db.update_scan_status(scan_id, 'running', started_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    db.add_log(scan_id, f"Scan started | Targets: {target_str} | Profile: {scan_type}")
    db.add_log(scan_id, f"Nmap args: {nmap_args}")

    try:
        nm = nmap.PortScanner()
        db.add_log(scan_id, f"Executing: nmap {nmap_args} {target_str}")

        nm.scan(hosts=target_str, arguments=nmap_args)

        db.add_log(scan_id, f"Nmap finished. Command: {nm.command_line()}")

        hosts_up = 0
        total_ports = 0
        total_vulns = 0
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        raw_results = {}

        for host_ip in nm.all_hosts():
            host_data = nm[host_ip]
            state = host_data.state()

            if state != "up":
                continue

            hosts_up += 1
            db.add_log(scan_id, f"Host UP: {host_ip} | State: {state}")

            host_result = {
                "ip": host_ip,
                "state": state,
                "hostnames": [],
                "os": "",
                "ports": []
            }

            # Hostnames
            if 'hostnames' in host_data:
                for hn in host_data['hostnames']:
                    if hn.get('name'):
                        host_result['hostnames'].append(hn['name'])

            # OS detection
            if 'osmatch' in host_data:
                for om in host_data['osmatch']:
                    host_result['os'] = om.get('name', '')
                    break

            # Scan each protocol (tcp, udp)
            for proto in host_data.all_protocols():
                ports = host_data[proto].keys()

                for port in sorted(ports):
                    port_info = host_data[proto][port]
                    if port_info.get('state') != 'open':
                        continue

                    total_ports += 1
                    service = port_info.get('name', 'unknown')
                    product = port_info.get('product', '')
                    version = port_info.get('version', '')
                    extra = port_info.get('extrainfo', '')
                    banner = f"{product} {version} {extra}".strip()

                    port_data = {
                        "port": port, "proto": proto, "state": "open",
                        "service": service, "product": product,
                        "version": version, "banner": banner
                    }
                    host_result['ports'].append(port_data)

                    db.add_log(scan_id, f"  Port {port}/{proto} open | {service} | {banner}")

                    # ─── Vulnerability Checks ───

                    # Check 1: Dangerous port
                    if port in DANGEROUS_PORTS:
                        pname, sev, cvss, desc, fix = DANGEROUS_PORTS[port]
                        db.add_vulnerability(scan_id,
                            host_ip=host_ip, port=port, protocol=proto,
                            service=service, product=product, version=version,
                            severity=sev,
                            title=f"Dangerous Port: {port}/{pname}",
                            description=desc, evidence=f"Port {port} ({pname}) is open",
                            remediation=fix, cvss_score=cvss, cve_ids="[]"
                        )
                        severity_counts[sev] += 1
                        total_vulns += 1
                        db.add_log(scan_id, f"  [!] VULN: Dangerous port {port}/{pname} ({sev})")

                    # Check 2: Known vulnerable versions
                    for svc_type, checks in VULN_DB.items():
                        for check in checks:
                            if check['match'] in banner or check['match'] in f"{product} {version}":
                                db.add_vulnerability(scan_id,
                                    host_ip=host_ip, port=port, protocol=proto,
                                    service=service, product=product, version=version,
                                    severity=check['sev'],
                                    title=check['title'],
                                    description=f"Detected vulnerable version: {banner}",
                                    evidence=f"Banner: {banner}",
                                    remediation=check['fix'],
                                    cvss_score=check['cvss'],
                                    cve_ids=json.dumps(check['cves'])
                                )
                                severity_counts[check['sev']] += 1
                                total_vulns += 1
                                db.add_log(scan_id, f"  [!] VULN: {check['title']} ({check['sev']})", "WARNING")

                    # Check 3: NSE script output (from --script=vuln etc.)
                    if 'script' in port_info:
                        for script_name, output in port_info['script'].items():
                            if 'VULNERABLE' in output.upper() or 'vuln' in script_name:
                                sev = "CRITICAL" if "VULNERABLE" in output.upper() else "HIGH"
                                cvss = 9.5 if sev == "CRITICAL" else 7.5

                                # Extract CVE from script output
                                cves = []
                                import re
                                cve_matches = re.findall(r'CVE-\d{4}-\d+', output)
                                cves.extend(cve_matches)

                                db.add_vulnerability(scan_id,
                                    host_ip=host_ip, port=port, protocol=proto,
                                    service=service, product=product, version=version,
                                    severity=sev,
                                    title=f"NSE: {script_name}",
                                    description=output[:500],
                                    evidence=f"Nmap script '{script_name}' output",
                                    remediation="Apply vendor patches. See CVE details.",
                                    cvss_score=cvss,
                                    cve_ids=json.dumps(cves)
                                )
                                severity_counts[sev] += 1
                                total_vulns += 1
                                db.add_log(scan_id, f"  [!] NSE VULN: {script_name} ({sev})", "WARNING")

            raw_results[host_ip] = host_result

        # Calculate overall risk
        if severity_counts["CRITICAL"] > 0:
            risk = "CRITICAL"
        elif severity_counts["HIGH"] > 0:
            risk = "HIGH"
        elif severity_counts["MEDIUM"] > 0:
            risk = "MEDIUM"
        elif severity_counts["LOW"] > 0:
            risk = "LOW"
        else:
            risk = "INFO"

        db.update_scan_status(scan_id, 'completed',
            finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            hosts_up=hosts_up, total_ports=total_ports,
            total_vulns=total_vulns,
            critical_count=severity_counts["CRITICAL"],
            high_count=severity_counts["HIGH"],
            medium_count=severity_counts["MEDIUM"],
            low_count=severity_counts["LOW"],
            info_count=severity_counts["INFO"],
            risk_level=risk,
            raw_results=json.dumps(raw_results)
        )

        db.add_log(scan_id, f"Scan completed | Hosts: {hosts_up} | Ports: {total_ports} | Vulns: {total_vulns} | Risk: {risk}")

    except nmap.PortScannerError as e:
        db.update_scan_status(scan_id, 'failed',
            finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        db.add_log(scan_id, f"Nmap error: {str(e)}", "ERROR")

    except Exception as e:
        db.update_scan_status(scan_id, 'failed',
            finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        db.add_log(scan_id, f"Scan error: {str(e)}", "ERROR")
