"""
Database Module - SQLite storage for targets, scans, vulnerabilities, schedules.
Everything is REAL data from actual scans.
"""

import sqlite3
import os
import json
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data', 'scanner.db')


def get_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            ip TEXT NOT NULL,
            description TEXT DEFAULT '',
            added_on TEXT DEFAULT (datetime('now','localtime')),
            is_active INTEGER DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_name TEXT NOT NULL,
            target_ids TEXT NOT NULL,
            scan_type TEXT NOT NULL DEFAULT 'standard',
            status TEXT DEFAULT 'pending',
            started_at TEXT,
            finished_at TEXT,
            hosts_up INTEGER DEFAULT 0,
            total_ports INTEGER DEFAULT 0,
            total_vulns INTEGER DEFAULT 0,
            critical_count INTEGER DEFAULT 0,
            high_count INTEGER DEFAULT 0,
            medium_count INTEGER DEFAULT 0,
            low_count INTEGER DEFAULT 0,
            info_count INTEGER DEFAULT 0,
            risk_level TEXT DEFAULT 'UNKNOWN',
            raw_results TEXT DEFAULT '{}',
            created_at TEXT DEFAULT (datetime('now','localtime'))
        );

        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            host_ip TEXT NOT NULL,
            port INTEGER,
            protocol TEXT DEFAULT 'tcp',
            service TEXT DEFAULT '',
            product TEXT DEFAULT '',
            version TEXT DEFAULT '',
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT DEFAULT '',
            evidence TEXT DEFAULT '',
            remediation TEXT DEFAULT '',
            cvss_score REAL DEFAULT 0.0,
            cve_ids TEXT DEFAULT '[]',
            found_at TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS schedules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            target_ids TEXT NOT NULL,
            scan_type TEXT NOT NULL DEFAULT 'standard',
            interval_type TEXT NOT NULL,
            interval_value INTEGER NOT NULL,
            is_active INTEGER DEFAULT 1,
            last_run TEXT,
            next_run TEXT,
            created_at TEXT DEFAULT (datetime('now','localtime'))
        );

        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            level TEXT DEFAULT 'INFO',
            message TEXT NOT NULL,
            timestamp TEXT DEFAULT (datetime('now','localtime')),
            FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
        );
    """)
    conn.commit()
    conn.close()


# ─── Target CRUD ───

def add_target(name, ip, description=""):
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO targets (name, ip, description) VALUES (?, ?, ?)",
        (name, ip, description)
    )
    conn.commit()
    tid = cur.lastrowid
    conn.close()
    return tid


def get_targets(active_only=True):
    conn = get_db()
    if active_only:
        rows = conn.execute("SELECT * FROM targets WHERE is_active=1 ORDER BY id DESC").fetchall()
    else:
        rows = conn.execute("SELECT * FROM targets ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_target(tid):
    conn = get_db()
    row = conn.execute("SELECT * FROM targets WHERE id=?", (tid,)).fetchone()
    conn.close()
    return dict(row) if row else None


def delete_target(tid):
    conn = get_db()
    conn.execute("UPDATE targets SET is_active=0 WHERE id=?", (tid,))
    conn.commit()
    conn.close()


# ─── Scan CRUD ───

def create_scan(scan_name, target_ids, scan_type):
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO scans (scan_name, target_ids, scan_type, status) VALUES (?, ?, ?, 'pending')",
        (scan_name, json.dumps(target_ids), scan_type)
    )
    conn.commit()
    sid = cur.lastrowid
    conn.close()
    return sid


def update_scan_status(scan_id, status, **kwargs):
    conn = get_db()
    sets = ["status=?"]
    vals = [status]
    for k, v in kwargs.items():
        sets.append(f"{k}=?")
        vals.append(v)
    vals.append(scan_id)
    conn.execute(f"UPDATE scans SET {','.join(sets)} WHERE id=?", vals)
    conn.commit()
    conn.close()


def get_scans(limit=50):
    conn = get_db()
    rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_scan(scan_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def delete_scan(scan_id):
    conn = get_db()
    conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    conn.commit()
    conn.close()


# ─── Vulnerability CRUD ───

def add_vulnerability(scan_id, **kwargs):
    conn = get_db()
    cols = ['scan_id'] + list(kwargs.keys())
    placeholders = ','.join(['?'] * len(cols))
    vals = [scan_id] + list(kwargs.values())
    conn.execute(
        f"INSERT INTO vulnerabilities ({','.join(cols)}) VALUES ({placeholders})", vals
    )
    conn.commit()
    conn.close()


def get_vulns_for_scan(scan_id):
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM vulnerabilities WHERE scan_id=? ORDER BY cvss_score DESC", (scan_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_all_vulns(limit=200):
    conn = get_db()
    rows = conn.execute(
        "SELECT v.*, s.scan_name FROM vulnerabilities v "
        "JOIN scans s ON v.scan_id=s.id ORDER BY v.cvss_score DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ─── Schedule CRUD ───

def add_schedule(name, target_ids, scan_type, interval_type, interval_value):
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO schedules (name, target_ids, scan_type, interval_type, interval_value) "
        "VALUES (?, ?, ?, ?, ?)",
        (name, json.dumps(target_ids), scan_type, interval_type, interval_value)
    )
    conn.commit()
    sid = cur.lastrowid
    conn.close()
    return sid


def get_schedules():
    conn = get_db()
    rows = conn.execute("SELECT * FROM schedules ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_schedule_run(sched_id, last_run, next_run):
    conn = get_db()
    conn.execute(
        "UPDATE schedules SET last_run=?, next_run=? WHERE id=?",
        (last_run, next_run, sched_id)
    )
    conn.commit()
    conn.close()


def toggle_schedule(sched_id, active):
    conn = get_db()
    conn.execute("UPDATE schedules SET is_active=? WHERE id=?", (1 if active else 0, sched_id))
    conn.commit()
    conn.close()


def delete_schedule(sched_id):
    conn = get_db()
    conn.execute("DELETE FROM schedules WHERE id=?", (sched_id,))
    conn.commit()
    conn.close()


# ─── Logs ───

def add_log(scan_id, message, level="INFO"):
    conn = get_db()
    conn.execute(
        "INSERT INTO scan_logs (scan_id, level, message) VALUES (?, ?, ?)",
        (scan_id, level, message)
    )
    conn.commit()
    conn.close()


def get_logs(scan_id=None, limit=100):
    conn = get_db()
    if scan_id:
        rows = conn.execute(
            "SELECT * FROM scan_logs WHERE scan_id=? ORDER BY id DESC LIMIT ?",
            (scan_id, limit)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM scan_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ─── Dashboard Stats ───

def get_dashboard_stats():
    conn = get_db()
    stats = {}
    stats['total_targets'] = conn.execute("SELECT COUNT(*) FROM targets WHERE is_active=1").fetchone()[0]
    stats['total_scans'] = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    stats['total_vulns'] = conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
    stats['active_schedules'] = conn.execute("SELECT COUNT(*) FROM schedules WHERE is_active=1").fetchone()[0]

    sev = conn.execute(
        "SELECT severity, COUNT(*) as cnt FROM vulnerabilities GROUP BY severity"
    ).fetchall()
    stats['by_severity'] = {r['severity']: r['cnt'] for r in sev}

    recent = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 5").fetchall()
    stats['recent_scans'] = [dict(r) for r in recent]

    top_vulns = conn.execute(
        "SELECT * FROM vulnerabilities ORDER BY cvss_score DESC LIMIT 5"
    ).fetchall()
    stats['top_vulns'] = [dict(r) for r in top_vulns]

    conn.close()
    return stats
