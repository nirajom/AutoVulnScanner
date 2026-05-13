#!/usr/bin/env python3
"""
AutoVulnScanner v2.0 — Full Web Dashboard
==========================================
Real nmap scanning. Real vulnerability analysis. Real reports.
No fake data. No demo mode. Everything live.

Usage:
    python app.py                    # Start on port 5000
    sudo python app.py               # With root for SYN scans
    python app.py --port 8080        # Custom port

Then open: http://localhost:5000
"""

import os, sys, json, argparse
from datetime import datetime, timedelta
from flask import Flask, render_template_string, request, redirect, url_for, jsonify, Response
from scanner import db
from scanner.engine import run_scan, SCAN_PROFILES, DANGEROUS_PORTS

# ─── APScheduler (optional) ───
try:
    from apscheduler.schedulers.background import BackgroundScheduler
    from apscheduler.triggers.interval import IntervalTrigger
    HAS_SCHEDULER = True
except ImportError:
    HAS_SCHEDULER = False

app = Flask(__name__)
app.secret_key = "autovulnscanner-secret-key"

scheduler_instance = None


# ─── Initialize ───
def init_app():
    global scheduler_instance
    db.init_db()

    if HAS_SCHEDULER:
        scheduler_instance = BackgroundScheduler()
        scheduler_instance.start()
        _load_schedules()


def _load_schedules():
    """Load active schedules from DB into APScheduler."""
    if not scheduler_instance:
        return
    for sched in db.get_schedules():
        if sched['is_active']:
            _add_scheduler_job(sched)


def _add_scheduler_job(sched):
    if not scheduler_instance:
        return
    job_id = f"schedule_{sched['id']}"
    # Remove existing job if any
    try:
        scheduler_instance.remove_job(job_id)
    except Exception:
        pass

    interval_map = {
        "minutes": {"minutes": sched['interval_value']},
        "hours": {"hours": sched['interval_value']},
        "days": {"days": sched['interval_value']},
    }
    kwargs = interval_map.get(sched['interval_type'], {"hours": sched['interval_value']})

    scheduler_instance.add_job(
        _scheduled_scan,
        trigger=IntervalTrigger(**kwargs),
        args=[sched],
        id=job_id,
        name=sched['name'],
        replace_existing=True
    )


def _scheduled_scan(sched):
    """Called by APScheduler when a scheduled scan fires."""
    target_ids = json.loads(sched['target_ids'])
    scan_name = f"[Scheduled] {sched['name']} - {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    scan_id = db.create_scan(scan_name, target_ids, sched['scan_type'])
    run_scan(scan_id)

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    interval_map = {"minutes": timedelta(minutes=sched['interval_value']),
                    "hours": timedelta(hours=sched['interval_value']),
                    "days": timedelta(days=sched['interval_value'])}
    delta = interval_map.get(sched['interval_type'], timedelta(hours=1))
    next_run = (datetime.now() + delta).strftime("%Y-%m-%d %H:%M:%S")
    db.update_schedule_run(sched['id'], now, next_run)


# ═══════════════════════════════════════════
#  HTML TEMPLATE — Full Dashboard GUI
# ═══════════════════════════════════════════
TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AutoVulnScanner</title>
<style>
    @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500;600&display=swap');

    :root {
        --bg: #08090d; --surface: #111318; --surface2: #1a1d25;
        --border: #262a35; --text: #d4d7e0; --text-dim: #7a7f8e;
        --accent: #4f8ff7; --accent-dim: #2a4a8a;
        --critical: #e54545; --high: #e87b35; --medium: #d4a932; --low: #3f88de; --info: #6b7280;
        --success: #34b97a; --danger: #e54545;
        --radius: 8px;
    }
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: 'IBM Plex Sans', sans-serif; background: var(--bg); color: var(--text); }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    code, .mono { font-family: 'IBM Plex Mono', monospace; }

    /* Layout */
    .shell { display: flex; min-height: 100vh; }
    .sidebar {
        width: 220px; background: var(--surface); border-right: 1px solid var(--border);
        padding: 1.25rem 0; position: fixed; top: 0; left: 0; height: 100vh;
        display: flex; flex-direction: column;
    }
    .sidebar .logo { padding: 0 1.25rem 1.25rem; border-bottom: 1px solid var(--border); }
    .sidebar .logo h1 { font-size: 1rem; font-weight: 700; display: flex; align-items: center; gap: .5rem; }
    .sidebar .logo .ver { font-size: .65rem; color: var(--text-dim); background: var(--surface2); padding: 1px 6px; border-radius: 3px; }
    .sidebar nav { padding: .75rem 0; flex: 1; }
    .sidebar nav a {
        display: flex; align-items: center; gap: .6rem;
        padding: .6rem 1.25rem; color: var(--text-dim); font-size: .85rem;
        font-weight: 500; transition: all .15s; text-decoration: none;
    }
    .sidebar nav a:hover, .sidebar nav a.active { color: var(--text); background: var(--surface2); }
    .sidebar nav a.active { border-right: 2px solid var(--accent); color: var(--accent); }
    .sidebar .footer { padding: .75rem 1.25rem; border-top: 1px solid var(--border); font-size: .7rem; color: var(--text-dim); }

    .main { margin-left: 220px; flex: 1; padding: 1.5rem 2rem; min-width: 0; }
    .page-title { font-size: 1.3rem; font-weight: 700; margin-bottom: 1.25rem; display: flex; align-items: center; gap: .5rem; }

    /* Cards */
    .card {
        background: var(--surface); border: 1px solid var(--border);
        border-radius: var(--radius); padding: 1.25rem; margin-bottom: 1rem;
    }
    .card h3 { font-size: .85rem; color: var(--text-dim); font-weight: 600; text-transform: uppercase; letter-spacing: .04em; margin-bottom: .75rem; }

    /* Stat Grid */
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px,1fr)); gap: .75rem; margin-bottom: 1.25rem; }
    .stat {
        background: var(--surface); border: 1px solid var(--border);
        border-radius: var(--radius); padding: 1rem; text-align: center;
    }
    .stat .num { font-size: 2rem; font-weight: 700; font-family: 'IBM Plex Mono', monospace; }
    .stat .lbl { font-size: .7rem; color: var(--text-dim); text-transform: uppercase; letter-spacing: .05em; margin-top: .15rem; }
    .c-critical { color: var(--critical); } .c-high { color: var(--high); }
    .c-medium { color: var(--medium); } .c-low { color: var(--low); }
    .c-accent { color: var(--accent); } .c-success { color: var(--success); }

    /* Tables */
    table { width: 100%; border-collapse: collapse; }
    th { font-size: .7rem; text-transform: uppercase; color: var(--text-dim); letter-spacing: .04em; text-align: left; padding: .6rem .75rem; border-bottom: 1px solid var(--border); background: var(--surface2); }
    td { padding: .6rem .75rem; border-bottom: 1px solid var(--border); font-size: .85rem; }
    tr:hover td { background: rgba(79,143,247,.03); }

    /* Badges */
    .badge {
        display: inline-block; padding: 2px 8px; border-radius: 3px;
        font-size: .7rem; font-weight: 600; font-family: 'IBM Plex Mono', monospace;
        text-transform: uppercase; letter-spacing: .03em;
    }
    .badge-critical { background: rgba(229,69,69,.15); color: var(--critical); border: 1px solid rgba(229,69,69,.3); }
    .badge-high { background: rgba(232,123,53,.15); color: var(--high); border: 1px solid rgba(232,123,53,.3); }
    .badge-medium { background: rgba(212,169,50,.15); color: var(--medium); border: 1px solid rgba(212,169,50,.3); }
    .badge-low { background: rgba(63,136,222,.15); color: var(--low); border: 1px solid rgba(63,136,222,.3); }
    .badge-info { background: rgba(107,114,128,.15); color: var(--info); border: 1px solid rgba(107,114,128,.3); }
    .badge-running { background: rgba(79,143,247,.15); color: var(--accent); border: 1px solid rgba(79,143,247,.3); }
    .badge-completed { background: rgba(52,185,122,.15); color: var(--success); border: 1px solid rgba(52,185,122,.3); }
    .badge-failed { background: rgba(229,69,69,.15); color: var(--danger); border: 1px solid rgba(229,69,69,.3); }
    .badge-pending { background: rgba(107,114,128,.15); color: var(--text-dim); border: 1px solid rgba(107,114,128,.3); }

    /* Forms */
    .form-group { margin-bottom: 1rem; }
    .form-group label { display: block; font-size: .8rem; font-weight: 600; color: var(--text-dim); margin-bottom: .3rem; }
    input[type="text"], input[type="number"], select, textarea {
        width: 100%; background: var(--surface2); border: 1px solid var(--border);
        border-radius: 6px; padding: .55rem .75rem; color: var(--text);
        font-family: 'IBM Plex Sans', sans-serif; font-size: .85rem;
    }
    input:focus, select:focus, textarea:focus { outline: none; border-color: var(--accent); }
    textarea { resize: vertical; min-height: 60px; }

    /* Buttons */
    .btn {
        display: inline-flex; align-items: center; gap: .4rem;
        padding: .5rem 1rem; border: none; border-radius: 6px;
        font-family: 'IBM Plex Sans', sans-serif; font-size: .8rem;
        font-weight: 600; cursor: pointer; transition: all .15s; text-decoration: none;
    }
    .btn-primary { background: var(--accent); color: #fff; }
    .btn-primary:hover { background: #3d7ae0; }
    .btn-danger { background: var(--danger); color: #fff; }
    .btn-danger:hover { background: #c93a3a; }
    .btn-sm { padding: .3rem .7rem; font-size: .75rem; }
    .btn-outline { background: transparent; border: 1px solid var(--border); color: var(--text-dim); }
    .btn-outline:hover { border-color: var(--accent); color: var(--accent); }

    /* Grid helpers */
    .row { display: flex; gap: 1rem; flex-wrap: wrap; }
    .col-half { flex: 1; min-width: 300px; }

    /* Checkbox grid */
    .check-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(200px,1fr)); gap: .5rem; }
    .check-item {
        display: flex; align-items: center; gap: .5rem; padding: .5rem .75rem;
        background: var(--surface2); border: 1px solid var(--border); border-radius: 6px;
        cursor: pointer; font-size: .82rem; transition: all .15s;
    }
    .check-item:hover { border-color: var(--accent); }
    .check-item input { accent-color: var(--accent); }

    /* Log viewer */
    .log-box {
        background: #050608; border: 1px solid var(--border); border-radius: 6px;
        padding: 1rem; max-height: 400px; overflow-y: auto;
        font-family: 'IBM Plex Mono', monospace; font-size: .78rem; line-height: 1.6;
    }
    .log-line { padding: 1px 0; }
    .log-INFO { color: var(--text-dim); }
    .log-WARNING { color: var(--medium); }
    .log-ERROR { color: var(--danger); }

    .vuln-bar { height: 6px; border-radius: 3px; background: var(--surface2); margin-top: .3rem; }
    .vuln-bar-fill { height: 100%; border-radius: 3px; transition: width .4s ease; }

    .empty-state { text-align: center; padding: 3rem; color: var(--text-dim); }
    .empty-state .icon { font-size: 2.5rem; margin-bottom: .75rem; }

    /* Profile cards in scan form */
    .profile-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px,1fr)); gap: .5rem; }
    .profile-card {
        padding: .65rem .75rem; background: var(--surface2); border: 2px solid var(--border);
        border-radius: 6px; cursor: pointer; transition: all .15s; text-align: center;
    }
    .profile-card:hover { border-color: var(--accent); }
    .profile-card.selected { border-color: var(--accent); background: rgba(79,143,247,.08); }
    .profile-card .name { font-weight: 600; font-size: .85rem; }
    .profile-card .desc { font-size: .7rem; color: var(--text-dim); margin-top: .2rem; }

    .refresh-hint { font-size: .75rem; color: var(--text-dim); margin-left: auto; }
    .flex-between { display: flex; justify-content: space-between; align-items: center; }
</style>
</head>
<body>

<div class="shell">
    <!-- Sidebar -->
    <div class="sidebar">
        <div class="logo">
            <h1>🛡️ VulnScanner <span class="ver">v2.0</span></h1>
        </div>
        <nav>
            <a href="/" class="{{ 'active' if page=='dashboard' }}">📊 Dashboard</a>
            <a href="/targets" class="{{ 'active' if page=='targets' }}">🎯 Targets</a>
            <a href="/scan" class="{{ 'active' if page=='scan' }}">⚡ New Scan</a>
            <a href="/scans" class="{{ 'active' if page=='scans' }}">📋 Scan History</a>
            <a href="/vulns" class="{{ 'active' if page=='vulns' }}">🔍 Findings</a>
            <a href="/schedules" class="{{ 'active' if page=='schedules' }}">⏱️ Schedules</a>
        </nav>
        <div class="footer">
            Pen Testing Project<br>B.Tech CSE — LPU
        </div>
    </div>

    <!-- Main Content -->
    <div class="main">
        {% block content %}{% endblock %}
    </div>
</div>

</body>
</html>
"""

# ─── Individual Page Templates ───

DASHBOARD_TPL = """
{% extends "base" %}
{% block content %}
<div class="page-title">📊 Dashboard</div>

<div class="stats">
    <div class="stat"><div class="num c-accent">{{ stats.total_targets }}</div><div class="lbl">Targets</div></div>
    <div class="stat"><div class="num c-success">{{ stats.total_scans }}</div><div class="lbl">Scans Run</div></div>
    <div class="stat"><div class="num c-critical">{{ stats.by_severity.get('CRITICAL', 0) }}</div><div class="lbl">Critical</div></div>
    <div class="stat"><div class="num c-high">{{ stats.by_severity.get('HIGH', 0) }}</div><div class="lbl">High</div></div>
    <div class="stat"><div class="num c-medium">{{ stats.by_severity.get('MEDIUM', 0) }}</div><div class="lbl">Medium</div></div>
    <div class="stat"><div class="num c-low">{{ stats.total_vulns }}</div><div class="lbl">Total Findings</div></div>
</div>

<div class="row">
    <div class="col-half">
        <div class="card">
            <h3>Recent Scans</h3>
            {% if stats.recent_scans %}
            <table>
                <thead><tr><th>Scan</th><th>Status</th><th>Risk</th><th>Vulns</th></tr></thead>
                <tbody>
                {% for s in stats.recent_scans %}
                <tr>
                    <td><a href="/scan/{{ s.id }}">{{ s.scan_name[:40] }}</a></td>
                    <td><span class="badge badge-{{ s.status }}">{{ s.status }}</span></td>
                    <td><span class="badge badge-{{ s.risk_level|lower }}">{{ s.risk_level }}</span></td>
                    <td class="mono">{{ s.total_vulns }}</td>
                </tr>
                {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="empty-state"><div class="icon">📡</div><p>No scans yet. <a href="/targets">Add targets</a> and <a href="/scan">run your first scan</a>.</p></div>
            {% endif %}
        </div>
    </div>
    <div class="col-half">
        <div class="card">
            <h3>Top Vulnerabilities</h3>
            {% if stats.top_vulns %}
            <table>
                <thead><tr><th>Finding</th><th>Host</th><th>Sev</th><th>CVSS</th></tr></thead>
                <tbody>
                {% for v in stats.top_vulns %}
                <tr>
                    <td>{{ v.title[:35] }}</td>
                    <td class="mono">{{ v.host_ip }}:{{ v.port }}</td>
                    <td><span class="badge badge-{{ v.severity|lower }}">{{ v.severity }}</span></td>
                    <td class="mono">{{ v.cvss_score }}</td>
                </tr>
                {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="empty-state"><div class="icon">✅</div><p>No vulnerabilities found yet.</p></div>
            {% endif %}
        </div>
    </div>
</div>
{% endblock %}
"""

TARGETS_TPL = """
{% extends "base" %}
{% block content %}
<div class="flex-between">
    <div class="page-title">🎯 Targets</div>
</div>

<div class="card">
    <h3>Add New Target</h3>
    <form method="POST" action="/targets/add" style="display:flex;gap:.75rem;flex-wrap:wrap;align-items:flex-end">
        <div class="form-group" style="flex:1;min-width:150px">
            <label>Name</label>
            <input type="text" name="name" placeholder="e.g. Win7-Vuln-VM" required>
        </div>
        <div class="form-group" style="flex:1;min-width:180px">
            <label>IP / CIDR</label>
            <input type="text" name="ip" placeholder="e.g. 192.168.122.5 or 10.0.0.0/24" required>
        </div>
        <div class="form-group" style="flex:2;min-width:200px">
            <label>Description</label>
            <input type="text" name="description" placeholder="e.g. Metasploitable 2 VM, Windows 7 SP1 etc.">
        </div>
        <div class="form-group">
            <button type="submit" class="btn btn-primary">+ Add Target</button>
        </div>
    </form>
</div>

<div class="card">
    <h3>Active Targets</h3>
    {% if targets %}
    <table>
        <thead><tr><th>#</th><th>Name</th><th>IP / CIDR</th><th>Description</th><th>Added</th><th></th></tr></thead>
        <tbody>
        {% for t in targets %}
        <tr>
            <td class="mono">{{ t.id }}</td>
            <td><strong>{{ t.name }}</strong></td>
            <td class="mono">{{ t.ip }}</td>
            <td>{{ t.description or '—' }}</td>
            <td class="mono" style="font-size:.75rem">{{ t.added_on }}</td>
            <td><a href="/targets/delete/{{ t.id }}" class="btn btn-danger btn-sm" onclick="return confirm('Remove this target?')">✕</a></td>
        </tr>
        {% endfor %}
        </tbody>
    </table>
    {% else %}
    <div class="empty-state"><div class="icon">🎯</div><p>No targets added yet. Add your vulnerable VMs above.</p></div>
    {% endif %}
</div>
{% endblock %}
"""

SCAN_FORM_TPL = """
{% extends "base" %}
{% block content %}
<div class="page-title">⚡ New Scan</div>

{% if not targets %}
<div class="card">
    <div class="empty-state">
        <div class="icon">🎯</div>
        <p>No targets available. <a href="/targets">Add targets first</a>.</p>
    </div>
</div>
{% else %}
<form method="POST" action="/scan/start">
    <div class="card">
        <h3>1. Scan Name</h3>
        <div class="form-group">
            <input type="text" name="scan_name" placeholder="e.g. Lab Scan — Win7 + Metasploitable"
                   value="Scan — {{ now }}" required>
        </div>
    </div>

    <div class="card">
        <h3>2. Select Targets</h3>
        <div class="check-grid">
        {% for t in targets %}
            <label class="check-item">
                <input type="checkbox" name="target_ids" value="{{ t.id }}">
                <div>
                    <strong>{{ t.name }}</strong><br>
                    <span class="mono" style="font-size:.75rem;color:var(--text-dim)">{{ t.ip }}</span>
                </div>
            </label>
        {% endfor %}
        </div>
    </div>

    <div class="card">
        <h3>3. Scan Profile</h3>
        <div class="profile-grid">
        {% for key, prof in profiles.items() %}
            <label class="profile-card" id="pc-{{ key }}" onclick="selectProfile('{{ key }}')">
                <input type="radio" name="scan_type" value="{{ key }}" style="display:none"
                       {{ 'checked' if key=='standard' }}>
                <div class="name">{{ prof.label }}</div>
                <div class="desc">{{ prof.desc }}</div>
            </label>
        {% endfor %}
        </div>
    </div>

    <button type="submit" class="btn btn-primary" style="font-size:.9rem;padding:.65rem 2rem">
        🚀 Start Scan
    </button>
</form>

<script>
function selectProfile(key) {
    document.querySelectorAll('.profile-card').forEach(c => c.classList.remove('selected'));
    document.getElementById('pc-'+key).classList.add('selected');
}
// Default selection
document.getElementById('pc-standard').classList.add('selected');
</script>
{% endif %}
{% endblock %}
"""

SCANS_TPL = """
{% extends "base" %}
{% block content %}
<div class="flex-between">
    <div class="page-title">📋 Scan History</div>
    <a href="/scan" class="btn btn-primary">+ New Scan</a>
</div>

<div class="card">
{% if scans %}
<table>
    <thead><tr><th>ID</th><th>Name</th><th>Type</th><th>Status</th><th>Hosts</th><th>Vulns</th><th>Risk</th><th>Started</th><th></th></tr></thead>
    <tbody>
    {% for s in scans %}
    <tr>
        <td class="mono">{{ s.id }}</td>
        <td><a href="/scan/{{ s.id }}">{{ s.scan_name[:45] }}</a></td>
        <td><span class="badge badge-info">{{ s.scan_type }}</span></td>
        <td><span class="badge badge-{{ s.status }}">{{ s.status }}</span></td>
        <td class="mono">{{ s.hosts_up }}</td>
        <td class="mono">{{ s.total_vulns }}</td>
        <td>{% if s.risk_level != 'UNKNOWN' %}<span class="badge badge-{{ s.risk_level|lower }}">{{ s.risk_level }}</span>{% else %}—{% endif %}</td>
        <td class="mono" style="font-size:.75rem">{{ s.started_at or '—' }}</td>
        <td>
            <a href="/scan/{{ s.id }}/delete" class="btn btn-danger btn-sm" onclick="return confirm('Delete this scan?')">✕</a>
        </td>
    </tr>
    {% endfor %}
    </tbody>
</table>
{% else %}
<div class="empty-state"><div class="icon">📡</div><p>No scans run yet.</p></div>
{% endif %}
</div>
{% endblock %}
"""

SCAN_DETAIL_TPL = """
{% extends "base" %}
{% block content %}
<div class="flex-between">
    <div class="page-title">📋 {{ scan.scan_name }}</div>
    <div>
        <span class="badge badge-{{ scan.status }}" style="font-size:.8rem;padding:4px 12px">{{ scan.status }}</span>
        {% if scan.status == 'running' %}
        <a href="/scan/{{ scan.id }}" class="btn btn-outline btn-sm" style="margin-left:.5rem">🔄 Refresh</a>
        {% endif %}
        <a href="/scan/{{ scan.id }}/report" class="btn btn-primary btn-sm" style="margin-left:.5rem">📄 HTML Report</a>
    </div>
</div>

{% if scan.status == 'running' %}
<div class="card" style="border-color:var(--accent);background:rgba(79,143,247,.05)">
    <p>⏳ <strong>Scan is running...</strong> Refresh this page to see progress. Nmap may take several minutes depending on target count and profile.</p>
</div>
<meta http-equiv="refresh" content="8">
{% endif %}

<div class="stats">
    <div class="stat"><div class="num c-accent">{{ scan.hosts_up }}</div><div class="lbl">Hosts Up</div></div>
    <div class="stat"><div class="num c-success">{{ scan.total_ports }}</div><div class="lbl">Open Ports</div></div>
    <div class="stat"><div class="num c-critical">{{ scan.critical_count }}</div><div class="lbl">Critical</div></div>
    <div class="stat"><div class="num c-high">{{ scan.high_count }}</div><div class="lbl">High</div></div>
    <div class="stat"><div class="num c-medium">{{ scan.medium_count }}</div><div class="lbl">Medium</div></div>
    <div class="stat">
        <div class="num" style="color:var(--text)">{{ scan.total_vulns }}</div><div class="lbl">Total Findings</div>
    </div>
</div>

{% if vulns %}
<div class="card">
    <h3>Vulnerabilities Found</h3>
    <table>
        <thead><tr><th>Severity</th><th>Title</th><th>Host</th><th>Port</th><th>Service</th><th>CVSS</th><th>CVEs</th></tr></thead>
        <tbody>
        {% for v in vulns %}
        <tr>
            <td><span class="badge badge-{{ v.severity|lower }}">{{ v.severity }}</span></td>
            <td><strong>{{ v.title }}</strong><br><span style="font-size:.75rem;color:var(--text-dim)">{{ v.description[:80] }}</span></td>
            <td class="mono">{{ v.host_ip }}</td>
            <td class="mono">{{ v.port }}</td>
            <td>{{ v.service }}</td>
            <td class="mono">{{ v.cvss_score }}</td>
            <td class="mono" style="font-size:.75rem">{{ v.cve_ids if v.cve_ids != '[]' else '—' }}</td>
        </tr>
        {% endfor %}
        </tbody>
    </table>
</div>
{% endif %}

<div class="card">
    <h3>Scan Logs</h3>
    <div class="log-box">
    {% for l in logs %}
        <div class="log-line log-{{ l.level }}"><span class="mono" style="font-size:.7rem;color:var(--text-dim)">{{ l.timestamp }}</span> [{{ l.level }}] {{ l.message }}</div>
    {% endfor %}
    {% if not logs %}
        <div class="log-line log-INFO">Waiting for scan to start...</div>
    {% endif %}
    </div>
</div>

<div class="card">
    <h3>Scan Metadata</h3>
    <table>
        <tr><td style="width:150px"><strong>Scan ID</strong></td><td class="mono">{{ scan.id }}</td></tr>
        <tr><td><strong>Profile</strong></td><td>{{ scan.scan_type }}</td></tr>
        <tr><td><strong>Target IDs</strong></td><td class="mono">{{ scan.target_ids }}</td></tr>
        <tr><td><strong>Started</strong></td><td class="mono">{{ scan.started_at or 'Pending' }}</td></tr>
        <tr><td><strong>Finished</strong></td><td class="mono">{{ scan.finished_at or '—' }}</td></tr>
        <tr><td><strong>Risk Level</strong></td><td><span class="badge badge-{{ scan.risk_level|lower }}">{{ scan.risk_level }}</span></td></tr>
    </table>
</div>
{% endblock %}
"""

VULNS_TPL = """
{% extends "base" %}
{% block content %}
<div class="page-title">🔍 All Findings</div>

<div class="card">
{% if vulns %}
<table>
    <thead><tr><th>Sev</th><th>Title</th><th>Host</th><th>Port</th><th>Service</th><th>CVSS</th><th>CVEs</th><th>Remediation</th></tr></thead>
    <tbody>
    {% for v in vulns %}
    <tr>
        <td><span class="badge badge-{{ v.severity|lower }}">{{ v.severity }}</span></td>
        <td><strong>{{ v.title }}</strong></td>
        <td class="mono">{{ v.host_ip }}</td>
        <td class="mono">{{ v.port }}</td>
        <td>{{ v.service }}</td>
        <td class="mono">{{ v.cvss_score }}</td>
        <td class="mono" style="font-size:.75rem">{{ v.cve_ids if v.cve_ids != '[]' else '—' }}</td>
        <td style="font-size:.8rem">{{ v.remediation[:60] }}</td>
    </tr>
    {% endfor %}
    </tbody>
</table>
{% else %}
<div class="empty-state"><div class="icon">✅</div><p>No findings yet. Run a scan first.</p></div>
{% endif %}
</div>
{% endblock %}
"""

SCHEDULES_TPL = """
{% extends "base" %}
{% block content %}
<div class="page-title">⏱️ Scheduled Scans</div>

{% if not has_scheduler %}
<div class="card" style="border-color:var(--medium)">
    <p>⚠️ APScheduler not installed. Run: <code>pip install apscheduler</code> for scheduling support.</p>
</div>
{% endif %}

<div class="card">
    <h3>Create Schedule</h3>
    <form method="POST" action="/schedules/add" style="display:flex;gap:.75rem;flex-wrap:wrap;align-items:flex-end">
        <div class="form-group" style="flex:1;min-width:150px">
            <label>Schedule Name</label>
            <input type="text" name="name" placeholder="e.g. Nightly Scan" required>
        </div>
        <div class="form-group" style="min-width:120px">
            <label>Scan Profile</label>
            <select name="scan_type">
                {% for k, p in profiles.items() %}
                <option value="{{ k }}">{{ p.label }}</option>
                {% endfor %}
            </select>
        </div>
        <div class="form-group" style="min-width:100px">
            <label>Every</label>
            <input type="number" name="interval_value" value="4" min="1" required>
        </div>
        <div class="form-group" style="min-width:100px">
            <label>Unit</label>
            <select name="interval_type">
                <option value="minutes">Minutes</option>
                <option value="hours" selected>Hours</option>
                <option value="days">Days</option>
            </select>
        </div>
        <div class="form-group" style="flex:2;min-width:200px">
            <label>Targets (select multiple)</label>
            <select name="target_ids" multiple style="height:60px">
                {% for t in targets %}
                <option value="{{ t.id }}">{{ t.name }} ({{ t.ip }})</option>
                {% endfor %}
            </select>
        </div>
        <div class="form-group">
            <button type="submit" class="btn btn-primary">+ Create</button>
        </div>
    </form>
</div>

<div class="card">
    <h3>Active Schedules</h3>
    {% if schedules %}
    <table>
        <thead><tr><th>Name</th><th>Profile</th><th>Interval</th><th>Targets</th><th>Last Run</th><th>Status</th><th></th></tr></thead>
        <tbody>
        {% for s in schedules %}
        <tr>
            <td><strong>{{ s.name }}</strong></td>
            <td><span class="badge badge-info">{{ s.scan_type }}</span></td>
            <td class="mono">Every {{ s.interval_value }} {{ s.interval_type }}</td>
            <td class="mono" style="font-size:.75rem">{{ s.target_ids }}</td>
            <td class="mono" style="font-size:.75rem">{{ s.last_run or 'Never' }}</td>
            <td>
                {% if s.is_active %}
                <span class="badge badge-completed">Active</span>
                {% else %}
                <span class="badge badge-pending">Paused</span>
                {% endif %}
            </td>
            <td>
                <a href="/schedules/toggle/{{ s.id }}" class="btn btn-outline btn-sm">{{ 'Pause' if s.is_active else 'Resume' }}</a>
                <a href="/schedules/delete/{{ s.id }}" class="btn btn-danger btn-sm" onclick="return confirm('Delete schedule?')">✕</a>
            </td>
        </tr>
        {% endfor %}
        </tbody>
    </table>
    {% else %}
    <div class="empty-state"><div class="icon">⏱️</div><p>No schedules created yet.</p></div>
    {% endif %}
</div>
{% endblock %}
"""

REPORT_TPL = """
<!DOCTYPE html>
<html><head>
<meta charset="UTF-8">
<title>Scan Report — {{ scan.scan_name }}</title>
<style>
    :root { --bg:#0a0c10;--s:#12151c;--s2:#1a1e28;--b:#252a38;--t:#d4d7e0;--td:#7a7f8e;
            --cr:#e54545;--hi:#e87b35;--md:#d4a932;--lo:#3f88de;--ac:#4f8ff7;--ok:#34b97a; }
    *{margin:0;padding:0;box-sizing:border-box}
    body{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--t);padding:2rem}
    .container{max-width:1100px;margin:0 auto}
    h1{font-size:1.5rem;margin-bottom:.25rem} h2{font-size:1.1rem;margin-bottom:.75rem;border-bottom:2px solid var(--ac);padding-bottom:.3rem}
    .subtitle{color:var(--td);font-size:.85rem}
    .section{background:var(--s);border:1px solid var(--b);border-radius:8px;padding:1.25rem;margin:1rem 0}
    .meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.75rem;margin:1rem 0}
    .meta-item{background:var(--s2);padding:.75rem;border-radius:6px}
    .meta-item label{font-size:.65rem;text-transform:uppercase;color:var(--td);letter-spacing:.04em}
    .meta-item .val{font-size:1rem;font-weight:600;margin-top:.15rem}
    .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:.5rem;margin:1rem 0}
    .stat{background:var(--s);border:1px solid var(--b);border-radius:8px;padding:1rem;text-align:center}
    .stat .n{font-size:2rem;font-weight:700;font-family:monospace}
    .stat .l{font-size:.65rem;color:var(--td);text-transform:uppercase}
    table{width:100%;border-collapse:collapse}
    th{font-size:.65rem;text-transform:uppercase;color:var(--td);padding:.5rem;border-bottom:1px solid var(--b);text-align:left;background:var(--s2)}
    td{padding:.5rem;border-bottom:1px solid var(--b);font-size:.8rem}
    code{background:var(--s2);padding:1px 4px;border-radius:2px;font-size:.8rem}
    .b{display:inline-block;padding:2px 7px;border-radius:3px;font-size:.65rem;font-weight:700;text-transform:uppercase;font-family:monospace}
    .b-cr{background:rgba(229,69,69,.15);color:var(--cr)} .b-hi{background:rgba(232,123,53,.15);color:var(--hi)}
    .b-md{background:rgba(212,169,50,.15);color:var(--md)} .b-lo{background:rgba(63,136,222,.15);color:var(--lo)}
    .finding{background:var(--s2);border-radius:6px;padding:1rem;margin:.75rem 0;border-left:3px solid var(--b)}
    .finding.f-cr{border-left-color:var(--cr)} .finding.f-hi{border-left-color:var(--hi)}
    .finding.f-md{border-left-color:var(--md)} .finding.f-lo{border-left-color:var(--lo)}
    .finding h4{margin-bottom:.5rem} .fix{background:rgba(52,185,122,.08);border-left:2px solid var(--ok);padding:.4rem .6rem;border-radius:4px;font-size:.8rem;margin-top:.5rem;color:var(--ok)}
    .risk-big{text-align:center;padding:1rem}
    .risk-big span{font-size:2rem;font-weight:800;padding:.3rem 1.5rem;border-radius:6px;font-family:monospace}
    .risk-cr{background:rgba(229,69,69,.15);color:var(--cr)} .risk-hi{background:rgba(232,123,53,.15);color:var(--hi)}
    .risk-md{background:rgba(212,169,50,.15);color:var(--md)} .risk-lo{background:rgba(63,136,222,.15);color:var(--lo)}
    .footer{text-align:center;padding:1.5rem;color:var(--td);font-size:.75rem;border-top:1px solid var(--b);margin-top:1.5rem}
    @media print{body{background:#fff;color:#111}.section{border:1px solid #ddd}}
</style>
</head><body>
<div class="container">
    <h1>🛡️ Vulnerability Scan Report</h1>
    <p class="subtitle">AutoVulnScanner v2.0 — Real Scan Results</p>

    <div class="meta">
        <div class="meta-item"><label>Scan ID</label><div class="val">{{ scan.id }}</div></div>
        <div class="meta-item"><label>Profile</label><div class="val">{{ scan.scan_type|upper }}</div></div>
        <div class="meta-item"><label>Started</label><div class="val">{{ scan.started_at }}</div></div>
        <div class="meta-item"><label>Finished</label><div class="val">{{ scan.finished_at }}</div></div>
        <div class="meta-item"><label>Status</label><div class="val">{{ scan.status|upper }}</div></div>
    </div>

    <div class="section">
        <div class="risk-big">
            <span class="risk-{{ scan.risk_level|lower }}">{{ scan.risk_level }}</span>
            <p style="color:var(--td);margin-top:.5rem;font-size:.85rem">{{ scan.total_vulns }} findings across {{ scan.hosts_up }} hosts</p>
        </div>
    </div>

    <div class="stats">
        <div class="stat"><div class="n" style="color:var(--cr)">{{ scan.critical_count }}</div><div class="l">Critical</div></div>
        <div class="stat"><div class="n" style="color:var(--hi)">{{ scan.high_count }}</div><div class="l">High</div></div>
        <div class="stat"><div class="n" style="color:var(--md)">{{ scan.medium_count }}</div><div class="l">Medium</div></div>
        <div class="stat"><div class="n" style="color:var(--lo)">{{ scan.low_count }}</div><div class="l">Low</div></div>
        <div class="stat"><div class="n" style="color:var(--ac)">{{ scan.total_vulns }}</div><div class="l">Total</div></div>
    </div>

    <div class="section">
        <h2>Vulnerability Summary</h2>
        <table>
            <thead><tr><th>Sev</th><th>Title</th><th>Host</th><th>Port</th><th>CVSS</th><th>CVEs</th></tr></thead>
            <tbody>
            {% for v in vulns %}
            <tr>
                <td><span class="b b-{{ v.severity[:2]|lower }}">{{ v.severity }}</span></td>
                <td><strong>{{ v.title }}</strong></td>
                <td><code>{{ v.host_ip }}</code></td>
                <td><code>{{ v.port }}</code></td>
                <td>{{ v.cvss_score }}</td>
                <td style="font-size:.75rem">{{ v.cve_ids if v.cve_ids != '[]' else '—' }}</td>
            </tr>
            {% endfor %}
            </tbody>
        </table>
    </div>

    <div class="section">
        <h2>Detailed Findings</h2>
        {% for v in vulns %}
        <div class="finding f-{{ v.severity[:2]|lower }}">
            <h4><span class="b b-{{ v.severity[:2]|lower }}">{{ v.severity }}</span> {{ v.title }} <span style="color:var(--td);font-weight:400;font-size:.8rem">CVSS {{ v.cvss_score }}</span></h4>
            <table style="margin:.3rem 0">
                <tr><td style="width:100px"><strong>Host</strong></td><td><code>{{ v.host_ip }}:{{ v.port }}/{{ v.protocol }}</code> ({{ v.service }})</td></tr>
                <tr><td><strong>Product</strong></td><td>{{ v.product }} {{ v.version }}</td></tr>
                <tr><td><strong>Evidence</strong></td><td>{{ v.evidence }}</td></tr>
                {% if v.cve_ids != '[]' %}<tr><td><strong>CVEs</strong></td><td>{{ v.cve_ids }}</td></tr>{% endif %}
            </table>
            {% if v.remediation %}<div class="fix">💡 {{ v.remediation }}</div>{% endif %}
        </div>
        {% endfor %}
        {% if not vulns %}
        <p style="color:var(--td);text-align:center;padding:1rem">No vulnerabilities found in this scan.</p>
        {% endif %}
    </div>

    <div class="footer">
        <p><strong>AutoVulnScanner v2.0</strong> — Automated Vulnerability Assessment</p>
        <p>Report generated {{ now }}</p>
        <p>⚠️ Confidential — Handle per data classification policy</p>
    </div>
</div>
</body></html>
"""


# ═══════════════════════════════════════════
#  ROUTES
# ═══════════════════════════════════════════

def render(template_str, page="", **kwargs):
    # Register base template
    env = app.jinja_env
    env.loader = app.jinja_env.loader
    from jinja2 import DictLoader, ChoiceLoader
    loader = ChoiceLoader([DictLoader({"base": TEMPLATE}), app.jinja_env.loader or DictLoader({})])
    env.loader = loader
    return render_template_string(template_str, page=page, **kwargs)


@app.route("/")
def dashboard():
    stats = db.get_dashboard_stats()
    return render(DASHBOARD_TPL, page="dashboard", stats=stats)


@app.route("/targets")
def targets():
    return render(TARGETS_TPL, page="targets", targets=db.get_targets())


@app.route("/targets/add", methods=["POST"])
def add_target():
    name = request.form.get("name", "").strip()
    ip = request.form.get("ip", "").strip()
    desc = request.form.get("description", "").strip()
    if name and ip:
        db.add_target(name, ip, desc)
    return redirect(url_for("targets"))


@app.route("/targets/delete/<int:tid>")
def delete_target(tid):
    db.delete_target(tid)
    return redirect(url_for("targets"))


@app.route("/scan")
def scan_form():
    return render(SCAN_FORM_TPL, page="scan",
                  targets=db.get_targets(), profiles=SCAN_PROFILES,
                  now=datetime.now().strftime("%Y-%m-%d %H:%M"))


@app.route("/scan/start", methods=["POST"])
def start_scan():
    scan_name = request.form.get("scan_name", "Untitled Scan")
    target_ids = request.form.getlist("target_ids")
    scan_type = request.form.get("scan_type", "standard")

    if not target_ids:
        return redirect(url_for("scan_form"))

    target_ids = [int(t) for t in target_ids]
    scan_id = db.create_scan(scan_name, target_ids, scan_type)
    run_scan(scan_id)

    return redirect(url_for("scan_detail", scan_id=scan_id))


@app.route("/scan/<int:scan_id>")
def scan_detail(scan_id):
    scan = db.get_scan(scan_id)
    if not scan:
        return redirect(url_for("scans"))
    vulns = db.get_vulns_for_scan(scan_id)
    logs = db.get_logs(scan_id)
    return render(SCAN_DETAIL_TPL, page="scans", scan=scan, vulns=vulns, logs=logs)


@app.route("/scan/<int:scan_id>/report")
def scan_report(scan_id):
    scan = db.get_scan(scan_id)
    if not scan:
        return "Scan not found", 404
    vulns = db.get_vulns_for_scan(scan_id)
    return render_template_string(REPORT_TPL, scan=scan, vulns=vulns,
                                  now=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))


@app.route("/scan/<int:scan_id>/delete")
def delete_scan(scan_id):
    db.delete_scan(scan_id)
    return redirect(url_for("scans"))


@app.route("/scans")
def scans():
    return render(SCANS_TPL, page="scans", scans=db.get_scans())


@app.route("/vulns")
def vulns():
    return render(VULNS_TPL, page="vulns", vulns=db.get_all_vulns())


@app.route("/schedules")
def schedules():
    return render(SCHEDULES_TPL, page="schedules",
                  schedules=db.get_schedules(), targets=db.get_targets(),
                  profiles=SCAN_PROFILES, has_scheduler=HAS_SCHEDULER)


@app.route("/schedules/add", methods=["POST"])
def add_schedule():
    name = request.form.get("name", "").strip()
    scan_type = request.form.get("scan_type", "standard")
    interval_type = request.form.get("interval_type", "hours")
    interval_value = int(request.form.get("interval_value", 4))
    target_ids = [int(t) for t in request.form.getlist("target_ids")]

    if name and target_ids:
        sid = db.add_schedule(name, target_ids, scan_type, interval_type, interval_value)
        sched = db.get_schedules()
        for s in sched:
            if s['id'] == sid:
                _add_scheduler_job(s)
                break
    return redirect(url_for("schedules"))


@app.route("/schedules/toggle/<int:sid>")
def toggle_schedule(sid):
    scheds = db.get_schedules()
    for s in scheds:
        if s['id'] == sid:
            new_state = not s['is_active']
            db.toggle_schedule(sid, new_state)
            if scheduler_instance:
                job_id = f"schedule_{sid}"
                if new_state:
                    _add_scheduler_job(s)
                else:
                    try: scheduler_instance.remove_job(job_id)
                    except: pass
            break
    return redirect(url_for("schedules"))


@app.route("/schedules/delete/<int:sid>")
def delete_schedule(sid):
    if scheduler_instance:
        try: scheduler_instance.remove_job(f"schedule_{sid}")
        except: pass
    db.delete_schedule(sid)
    return redirect(url_for("schedules"))


# ─── API Endpoint (JSON) ───
@app.route("/api/scan/<int:scan_id>")
def api_scan(scan_id):
    scan = db.get_scan(scan_id)
    vulns = db.get_vulns_for_scan(scan_id)
    return jsonify({"scan": scan, "vulnerabilities": vulns})


# ═══════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AutoVulnScanner Web Dashboard")
    parser.add_argument("--port", "-p", type=int, default=5000)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    init_app()

    print(f"""
╔═══════════════════════════════════════════════╗
║      🛡️  AutoVulnScanner v2.0                ║
║      Real Scanning. Real Results.             ║
╠═══════════════════════════════════════════════╣
║  Dashboard: http://localhost:{args.port}            ║
║  Scheduler: {'✅ Active' if HAS_SCHEDULER else '❌ Install apscheduler'}            ║
║  Nmap:      Required (apt install nmap)       ║
╚═══════════════════════════════════════════════╝
    """)

    app.run(host=args.host, port=args.port, debug=args.debug)
