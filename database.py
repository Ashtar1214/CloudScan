import sqlite3
import json
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

DB_NAME = "cloudscan.db"

def get_db():
    conn = sqlite3.connect(DB_NAME, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE,
                    password_hash TEXT,
                    created_at TEXT
                )''')
    c.execute('''CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    target TEXT,
                    scan_type TEXT,
                    ports TEXT,
                    scripts TEXT,
                    status TEXT,
                    result_json TEXT,
                    started_at TEXT,
                    completed_at TEXT,
                    FOREIGN KEY(user_id) REFERENCES users(id)
                )''')
    conn.commit()
    conn.close()

def register_user(username, password):
    conn = get_db()
    c = conn.cursor()
    hash_pw = generate_password_hash(password)
    try:
        c.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                  (username, hash_pw, datetime.now().isoformat()))
        conn.commit()
        user_id = c.lastrowid
        conn.close()
        return user_id
    except sqlite3.IntegrityError:
        conn.close()
        return None

def login_user(username, password):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT id, password_hash FROM users WHERE username = ?", (username,))
    row = c.fetchone()
    conn.close()
    if row and check_password_hash(row["password_hash"], password):
        return row["id"]
    return None

def create_scan(user_id, target, scan_type, ports, scripts):
    conn = get_db()
    c = conn.cursor()
    c.execute('''INSERT INTO scans 
                 (user_id, target, scan_type, ports, scripts, status, started_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)''',
              (user_id, target, scan_type, ports, scripts, "pending", datetime.now().isoformat()))
    scan_id = c.lastrowid
    conn.commit()
    conn.close()
    return scan_id

def update_scan_result(scan_id, status, result_dict):
    conn = get_db()
    c = conn.cursor()
    c.execute('''UPDATE scans 
                 SET status = ?, result_json = ?, completed_at = ?
                 WHERE id = ?''',
              (status, json.dumps(result_dict), datetime.now().isoformat(), scan_id))
    conn.commit()
    conn.close()

def get_scan(scan_id):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT id, user_id, target, scan_type, ports, scripts, status, result_json, started_at, completed_at FROM scans WHERE id = ?", (scan_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return None
    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "target": row["target"],
        "scan_type": row["scan_type"],
        "ports": row["ports"],
        "scripts": row["scripts"],
        "status": row["status"],
        "result": json.loads(row["result_json"]) if row["result_json"] else None,
        "started_at": row["started_at"],
        "completed_at": row["completed_at"]
    }

def get_user_scans(user_id, limit=20):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT id, target, scan_type, status, completed_at FROM scans WHERE user_id = ? ORDER BY completed_at DESC LIMIT ?", (user_id, limit))
    rows = c.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_scan_stats(user_id):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) as total, SUM(CASE WHEN status='completed' THEN 1 ELSE 0 END) as completed FROM scans WHERE user_id = ?", (user_id,))
    row = c.fetchone()
    conn.close()
    return {"total": row["total"] if row["total"] else 0, "completed": row["completed"] if row["completed"] else 0}