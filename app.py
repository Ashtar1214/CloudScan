import re
import threading
from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from database import init_db, register_user, login_user, create_scan, update_scan_result, get_scan, get_user_scans, get_scan_stats
from scanner import run_advanced_scan_sync

app = Flask(__name__)
app.secret_key = "change-this-in-production-12345"
app.debug = False

init_db()

limiter = Limiter(get_remote_address, app=app, default_limits=["10 per minute"], storage_uri="memory://")

def run_scan_task(scan_id, target, scan_type, ports, detect_tech):
    result = run_advanced_scan_sync(target, scan_type, ports, detect_tech)
    if "error" in result:
        update_scan_result(scan_id, "error", result)
    else:
        update_scan_result(scan_id, "completed", result)

# ---------- Frontend pages ----------
@app.route('/')
def home():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        confirm = request.form.get('confirm')
        if not username or not password:
            return render_template('register.html', error="Username and password required")
        if password != confirm:
            return render_template('register.html', error="Passwords do not match")
        user_id = register_user(username, password)
        if user_id:
            session['user_id'] = user_id
            session['username'] = username
            return redirect(url_for('dashboard'))
        else:
            return render_template('register.html', error="Username already exists")
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        user_id = login_user(username, password)
        if user_id:
            session['user_id'] = user_id
            session['username'] = username
            return redirect(url_for('dashboard'))
        else:
            return render_template('login.html', error="Invalid credentials")
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    stats = get_scan_stats(session['user_id'])
    recent_scans = get_user_scans(session['user_id'], limit=5)
    return render_template('dashboard.html', stats=stats, recent_scans=recent_scans, username=session['username'])

@app.route('/history')
def history():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    scans = get_user_scans(session['user_id'], limit=50)
    return render_template('history.html', scans=scans)

@app.route('/docs')
def docs():
    return render_template('docs.html')

@app.route('/settings')
def settings():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('settings.html')

# ---------- API endpoints ----------
@app.route('/api/scan', methods=['POST'])
@limiter.limit("3 per minute")
def start_scan():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json()
    target = data.get('target', '').strip()
    scan_type = data.get('scan_type', 'quick')
    ports = data.get('ports', '1-1000')
    detect_tech = data.get('detect_tech', False)

    if not target or not re.match(r'^[a-zA-Z0-9\.\-]+$', target):
        return jsonify({"error": "Invalid target"}), 400
    if ports != "-p-":
        if not re.match(r'^\d+(-\d+)?(,\d+(-\d+)?)*$', ports):
            return jsonify({"error": "Invalid port format"}), 400

    scan_id = create_scan(session['user_id'], target, scan_type, ports, "none")
    thread = threading.Thread(target=run_scan_task, args=(scan_id, target, scan_type, ports, detect_tech))
    thread.daemon = True
    thread.start()
    return jsonify({"scan_id": scan_id})

@app.route('/api/result/<int:scan_id>')
def get_scan_result(scan_id):
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    scan = get_scan(scan_id)
    if not scan or scan['user_id'] != session['user_id']:
        return jsonify({"error": "Not found"}), 404
    return jsonify(scan)

@app.route('/api/stats')
def api_stats():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    stats = get_scan_stats(session['user_id'])
    return jsonify(stats)

@app.route('/debug/nmap')
def debug_nmap():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    import subprocess
    import os
    
    # Check nmap binary
    nmap_path = subprocess.run(["which", "nmap"], capture_output=True, text=True).stdout.strip()
    
    # Run version
    try:
        version = subprocess.run(["nmap", "--version"], capture_output=True, text=True, timeout=5)
        version_ok = version.returncode == 0
        version_out = version.stdout[:300] if version_ok else version.stderr[:300]
    except Exception as e:
        version_ok = False
        version_out = str(e)
    
    # Test simple TCP connect scan on scanme.nmap.org port 80
    test_cmd = ["nmap", "-sT", "-p", "80", "scanme.nmap.org"]
    try:
        test = subprocess.run(test_cmd, capture_output=True, text=True, timeout=30)
        test_output = test.stdout
        test_error = test.stderr
        test_has_open = "open" in test_output and "80/tcp open" in test_output
    except Exception as e:
        test_output = str(e)
        test_error = ""
        test_has_open = False
    
    return jsonify({
        "nmap_path": nmap_path,
        "version_ok": version_ok,
        "version_output": version_out,
        "test_command": " ".join(test_cmd),
        "test_exit_code": test.returncode if 'test' in locals() else None,
        "test_stdout": test_output[:1000] if 'test_output' in locals() else "",
        "test_stderr": test_error[:500] if test_error else "",
        "test_found_open_80": test_has_open if 'test_has_open' in locals() else False
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, threaded=True)