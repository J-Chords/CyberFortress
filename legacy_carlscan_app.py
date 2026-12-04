# app.py — CarlScan: Cloud-Based Web Vulnerability Assessment Platform
from zap_helper import (
    connect_zap, run_spider, run_passive_scan, run_active_scan, generate_report,
    get_intercepted_requests, run_fuzzing, run_auth_testing, scan_api_endpoints
)
import zap_helper
from remediation_db import get_remediation
from flask import (
    Flask, render_template, redirect, url_for, send_file, request, jsonify,
    session, g
)
from functools import wraps
from urllib.parse import urlparse
import sqlite3, datetime, json, os
import markupsafe
from werkzeug.security import generate_password_hash, check_password_hash
from risk_assessment import get_risk_data, calculate_overall_risk

app = Flask(__name__)
app.secret_key = os.environ.get('CYBERFORTRESS_SECRET_KEY') or os.environ.get('CARLSCAN_SECRET_KEY') or os.urandom(32)

# ─── Demo login (session-based, lightweight) ───────────────────────
APP_USERNAME = os.environ.get('CYBERFORTRESS_USERNAME', os.environ.get('CARLSCAN_USERNAME', 'demo'))
APP_PASSWORD_HASH = generate_password_hash(os.environ.get('CYBERFORTRESS_PASSWORD', os.environ.get('CARLSCAN_PASSWORD', 'CyberFortress#2026')))

SETTINGS_FILE = 'carlscan_settings.json'

scan_data = {
    'urls': [],
    'alerts': [],
    'spider_done': False,
    'passive_done': False,
    'active_done': False,
    'proxy_done': False,
    'fuzz_done': False,
    'auth_done': False,
    'api_done': False,
    'proxy_requests': [],
    'fuzz_results': [],
    'auth_results': [],
    'api_results': [],
    'active_alerts': {
        'all': [],
        'high': [],
        'medium': [],
        'low': [],
        'info': []
    }
}

# App-level state describing the current target/scan configuration.
# Not persisted across restarts — it mirrors the in-memory scan_data lifecycle.
app_state = {
    'app_name': 'CarlScan Security Lab (local test target)',
    'target_url': zap_helper.get_target(),
    'scan_mode': 'standard',
    'modules': {'spider': True, 'passive': True, 'active': True},
    'authorized': False,
    'started_at': None,
}


def reset_scan_data():
    scan_data['urls'] = []
    scan_data['alerts'] = []
    scan_data['spider_done'] = False
    scan_data['passive_done'] = False
    scan_data['active_done'] = False
    scan_data['proxy_done'] = False
    scan_data['fuzz_done'] = False
    scan_data['auth_done'] = False
    scan_data['api_done'] = False
    scan_data['proxy_requests'] = []
    scan_data['fuzz_results'] = []
    scan_data['auth_results'] = []
    scan_data['api_results'] = []
    scan_data['active_alerts'] = {'all': [], 'high': [], 'medium': [], 'low': [], 'info': []}


def load_settings():
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE) as f:
                data = json.load(f)
            if data.get('zap_host') and data.get('zap_port'):
                zap_helper.set_zap_connection(data['zap_host'], data['zap_port'])
            if data.get('target_url'):
                zap_helper.set_target(data['target_url'])
                app_state['target_url'] = data['target_url']
        except Exception as e:
            print(f'[CarlScan] Could not load settings file: {e}')


def save_settings():
    conn_info = zap_helper.get_zap_connection()
    try:
        with open(SETTINGS_FILE, 'w') as f:
            json.dump({
                'zap_host': conn_info['host'],
                'zap_port': conn_info['port'],
                'target_url': zap_helper.get_target(),
            }, f, indent=2)
    except Exception as e:
        print(f'[CarlScan] Could not save settings file: {e}')


load_settings()

# ─── Security Headers ─────────────────────────────────
@app.after_request
def add_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Server'] = 'WebServer'
    return response

# ─── DB Init ──────────────────────────────────────────
def init_db():
    conn = sqlite3.connect('scan_history.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS scan_results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_date TEXT, scan_type TEXT, target_url TEXT,
        high_count INTEGER, medium_count INTEGER,
        low_count INTEGER, info_count INTEGER,
        total_alerts INTEGER, alerts_json TEXT
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS fix_status (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vuln_name TEXT UNIQUE, status TEXT,
        fixed_date TEXT, notes TEXT
    )''')
    conn.commit()
    conn.close()

# The competition edition initialises its non-destructive runtime database in
# cyberfortress_app.py. The baseline schema remains below for attribution only.

# ─── Auth helpers ──────────────────────────────────────
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get('logged_in'):
            return redirect(url_for('login', next=request.path))
        return view(*args, **kwargs)
    return wrapped


@app.before_request
def load_zap_status_for_topbar():
    g.zap_status = None
    g.zap_version = None
    if request.endpoint and request.endpoint not in ('login', 'static'):
        _, version, status = connect_zap()
        g.zap_status = status
        g.zap_version = version


@app.context_processor
def inject_globals():
    if scan_data['active_done']:
        scan_status_label = 'Completed'
    elif scan_data['spider_done'] or scan_data['passive_done']:
        scan_status_label = 'In Progress'
    else:
        scan_status_label = 'Not Started'
    return {
        'app_state': app_state,
        'scan_status_label': scan_status_label,
        'logged_in': session.get('logged_in', False),
        'current_username': session.get('username'),
    }


# ─── Helper functions ─────────────────────────────────
def get_fix_status(vuln_name):
    try:
        conn = sqlite3.connect('scan_history.db')
        c = conn.cursor()
        c.execute('SELECT status FROM fix_status WHERE vuln_name = ?', (vuln_name,))
        row = c.fetchone()
        conn.close()
        return row[0] if row else 'pending'
    except:
        return 'pending'

def save_scan_to_db(scan_type='manual'):
    try:
        alerts = scan_data['active_alerts']
        high   = len(alerts.get('high', []))
        medium = len(alerts.get('medium', []))
        low    = len(alerts.get('low', []))
        info   = len(alerts.get('info', []))
        conn = sqlite3.connect('scan_history.db')
        c = conn.cursor()
        c.execute('''INSERT INTO scan_results
            (scan_date, scan_type, target_url, high_count, medium_count,
             low_count, info_count, total_alerts, alerts_json)
            VALUES (?,?,?,?,?,?,?,?,?)''', (
            datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            scan_type, zap_helper.get_target(),
            high, medium, low, info,
            high + medium + low + info,
            json.dumps(alerts.get('all', [])[:10])
        ))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"DB save error: {e}")


def get_recent_scans(limit=5):
    try:
        conn = sqlite3.connect('scan_history.db')
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute('SELECT * FROM scan_results ORDER BY scan_date DESC LIMIT ?', (limit,))
        rows = [dict(r) for r in c.fetchall()]
        conn.close()
        return rows
    except Exception:
        return []


def is_valid_target_url(url):
    try:
        parsed = urlparse(url)
        return parsed.scheme in ('http', 'https') and bool(parsed.netloc)
    except Exception:
        return False


# ─── Auth routes ───────────────────────────────────────
@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('logged_in'):
        return redirect(url_for('home'))
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if username == APP_USERNAME and check_password_hash(APP_PASSWORD_HASH, password):
            session['logged_in'] = True
            session['username'] = username
            next_url = request.args.get('next') or url_for('home')
            return redirect(next_url)
        error = 'Invalid username or password.'
    return render_template('login.html', error=error)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ─── Dashboard (security overview) ─────────────────────
@app.route('/')
@login_required
def home():
    recent_scans = get_recent_scans(5)
    latest_db = recent_scans[0] if recent_scans else None

    has_live_data = scan_data['active_done']
    has_history_only = (not has_live_data) and latest_db is not None

    critical_count = None
    if has_live_data:
        alerts = scan_data['active_alerts'].get('all', [])
        seen = set()
        for alert in alerts:
            name = alert.get('alert', alert.get('name', 'Unknown'))
            if name in seen:
                continue
            seen.add(name)
            risk = get_risk_data(name)
            if risk['risk_level'] == 'Critical':
                critical_count = (critical_count or 0) + 1
        if critical_count is None:
            critical_count = 0

    if has_live_data:
        high = len(scan_data['active_alerts']['high'])
        medium = len(scan_data['active_alerts']['medium'])
        low = len(scan_data['active_alerts']['low'])
        info = len(scan_data['active_alerts']['info'])
        total = high + medium + low + info
        overall = calculate_overall_risk(high, medium, low)
        latest_status = 'Completed just now'
    elif has_history_only:
        high = latest_db['high_count']
        medium = latest_db['medium_count']
        low = latest_db['low_count']
        info = latest_db['info_count']
        total = latest_db['total_alerts']
        overall = calculate_overall_risk(high, medium, low)
        latest_status = f"From last scan on {latest_db['scan_date']}"
    else:
        high = medium = low = info = total = 0
        overall = {'score': 0, 'level': 'N/A', 'color': 'gray', 'message': 'No scans have been run yet.'}
        latest_status = 'No scans yet'

    fixed_count = 0
    if has_live_data:
        for alert in scan_data['active_alerts'].get('all', []):
            name = alert.get('alert', alert.get('name', 'Unknown'))
            if get_fix_status(name) == 'fixed':
                fixed_count += 1

    return render_template('dashboard.html',
        has_live_data=has_live_data,
        has_history_only=has_history_only,
        critical_count=critical_count,
        high=high, medium=medium, low=low, info=info, total=total,
        overall=overall,
        latest_status=latest_status,
        recent_scans=recent_scans,
        fixed_count=fixed_count,
    )


# ─── New Scan ───────────────────────────────────────────
@app.route('/new-scan', methods=['GET', 'POST'])
@login_required
def new_scan():
    error = None
    if request.method == 'POST':
        app_name = request.form.get('app_name', '').strip() or 'Unnamed Application'
        target_url = request.form.get('target_url', '').strip()
        scan_mode = request.form.get('scan_mode', 'standard')
        modules = request.form.getlist('modules')
        authorized = request.form.get('confirm_authorized') == 'on'

        if not is_valid_target_url(target_url):
            error = 'Please enter a valid target URL, including http:// or https://.'
        elif not authorized:
            error = 'You must confirm you are authorized to assess this application before starting a scan.'
        else:
            zap_helper.set_target(target_url)
            save_settings()
            reset_scan_data()
            app_state['app_name'] = app_name
            app_state['target_url'] = target_url
            app_state['scan_mode'] = scan_mode
            app_state['modules'] = {
                'spider': 'spider' in modules,
                'passive': 'passive' in modules,
                'active': 'active' in modules,
            }
            app_state['authorized'] = True
            app_state['started_at'] = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            return redirect(url_for('scan_progress'))

    return render_template('new_scan.html', error=error, defaults=app_state)


# ─── Scan Progress (the original scanner control center) ──
@app.route('/scan-progress')
@login_required
def scan_progress():
    zap, version, status = connect_zap()
    report_exists = os.path.exists(os.path.join('reports', 'scan_report.html'))
    return render_template('scan_progress.html',
        zap_status=status,
        zap_version=version,
        scan_data=scan_data,
        report_exists=report_exists,
    )

@app.route('/spider')
@login_required
def spider():
    zap, version, status = connect_zap()
    if zap:
        urls = run_spider(zap)
        scan_data['urls'] = urls
        scan_data['spider_done'] = True
    return redirect(url_for('scan_progress'))

@app.route('/passive')
@login_required
def passive():
    zap, version, status = connect_zap()
    if zap:
        alerts = run_passive_scan(zap)
        scan_data['alerts'] = alerts
        scan_data['passive_done'] = True
    return redirect(url_for('scan_progress'))

@app.route('/active')
@login_required
def active():
    zap, version, status = connect_zap()
    if zap:
        results = run_active_scan(zap)
        scan_data['active_alerts'] = results
        scan_data['active_done'] = True
        save_scan_to_db('initial')
    return redirect(url_for('scan_progress'))

@app.route('/report')
@login_required
def report():
    json_path, html_path = generate_report(scan_data)
    return send_file(html_path, as_attachment=True, download_name='carlscan_report.html')

@app.route('/report/json')
@login_required
def report_json():
    json_path, html_path = generate_report(scan_data)
    return send_file(json_path, as_attachment=True, download_name='carlscan_report.json')

@app.route('/proxy')
@login_required
def proxy():
    zap, version, status = connect_zap()
    if zap:
        requests_list = get_intercepted_requests(zap)
        scan_data['proxy_requests'] = requests_list
        scan_data['proxy_done'] = True
    return redirect(url_for('scan_progress'))

@app.route('/fuzz')
@login_required
def fuzz():
    zap, version, status = connect_zap()
    if zap:
        results = run_fuzzing(zap)
        scan_data['fuzz_results'] = results
        scan_data['fuzz_done'] = True
    return redirect(url_for('scan_progress'))

@app.route('/auth')
@login_required
def auth():
    zap, version, status = connect_zap()
    if zap:
        results = run_auth_testing(zap)
        scan_data['auth_results'] = results
        scan_data['auth_done'] = True
    return redirect(url_for('scan_progress'))

@app.route('/api-scan')
@login_required
def api_scan():
    zap, version, status = connect_zap()
    if zap:
        results = scan_api_endpoints(zap)
        scan_data['api_results'] = results
        scan_data['api_done'] = True
    return redirect(url_for('scan_progress'))


# ─── Vulnerabilities ────────────────────────────────────
@app.route('/vulnerabilities')
@login_required
def vulnerabilities():
    alerts = scan_data['active_alerts'].get('all', [])
    findings = []
    for idx, alert in enumerate(alerts):
        name = alert.get('alert', alert.get('name', 'Unknown'))
        findings.append({
            'idx': idx,
            'name': name,
            'risk': alert.get('risk', 'Informational'),
            'confidence': alert.get('confidence', 'N/A'),
            'url': alert.get('url', 'N/A'),
            'param': alert.get('param', ''),
            'status': get_fix_status(name),
        })
    return render_template('vulnerabilities.html', findings=findings, total=len(findings))


@app.route('/vulnerabilities/<int:idx>')
@login_required
def vulnerability_detail(idx):
    alerts = scan_data['active_alerts'].get('all', [])
    if idx < 0 or idx >= len(alerts):
        return redirect(url_for('vulnerabilities'))
    alert = alerts[idx]
    name = alert.get('alert', alert.get('name', 'Unknown'))
    risk = get_risk_data(name)
    guide = get_remediation(name)
    return render_template('vulnerability_detail.html',
        alert=alert, idx=idx, name=name, risk=risk, guide=guide,
        status=get_fix_status(name),
    )


# ─── Remediation ────────────────────────────────────────
@app.route('/remediation')
@login_required
def remediation():
    alerts = scan_data['active_alerts'].get('all', [])
    vuln_list = []
    for alert in alerts:
        name = alert.get('alert', alert.get('name', 'Unknown'))
        guide = get_remediation(name)
        vuln_list.append({
            'name': name,
            'risk': alert.get('risk', guide['risk']),
            'url': alert.get('url', 'N/A'),
            'description': guide['description'],
            'root_cause': guide['root_cause'],
            'steps': guide['steps'],
            'fix_code': markupsafe.Markup(guide['fix_code'].replace('{{', '{ {').replace('}}', '} }')),
            'fix_file': guide['fix_file'],
            'references': guide['references'],
            'verify_command': guide['verify_command'],
            'status': get_fix_status(name)
        })
    fixed = sum(1 for v in vuln_list if v['status'] == 'fixed')
    return render_template('remediation.html',
                           vulns=vuln_list,
                           total=len(vuln_list),
                           fixed=fixed)

@app.route('/mark-fixed', methods=['POST'])
@login_required
def mark_fixed():
    vuln_name = request.form.get('vuln_name')
    notes = request.form.get('notes', '')
    conn = sqlite3.connect('scan_history.db')
    c = conn.cursor()
    c.execute('''INSERT OR REPLACE INTO fix_status
                 (vuln_name, status, fixed_date, notes)
                 VALUES (?, 'fixed', ?, ?)''',
              (vuln_name, datetime.datetime.now().strftime('%Y-%m-%d %H:%M'), notes))
    conn.commit()
    conn.close()
    return jsonify({'success': True})

@app.route('/rescan')
@login_required
def rescan():
    zap, version, status = connect_zap()
    if not zap:
        return redirect(url_for('scan_progress'))
    scan_data['urls'] = run_spider(zap)
    scan_data['spider_done'] = True
    scan_data['alerts'] = run_passive_scan(zap)
    scan_data['passive_done'] = True
    results = run_active_scan(zap)
    scan_data['active_alerts'] = results
    scan_data['active_done'] = True
    save_scan_to_db('rescan')
    return redirect(url_for('compare'))

@app.route('/compare')
@login_required
def compare():
    conn = sqlite3.connect('scan_history.db')
    c = conn.cursor()
    c.execute('SELECT * FROM scan_results ORDER BY scan_date ASC LIMIT 2')
    rows = c.fetchall()
    conn.close()
    before, after, improvement = None, None, None
    if len(rows) >= 1:
        before = {'date': rows[0][1], 'high': rows[0][4],
                  'medium': rows[0][5], 'low': rows[0][6], 'total': rows[0][8]}
    if len(rows) >= 2:
        after  = {'date': rows[1][1], 'high': rows[1][4],
                  'medium': rows[1][5], 'low': rows[1][6], 'total': rows[1][8]}
    if before and after:
        improvement = {
            'high_diff':   before['high']   - after['high'],
            'medium_diff': before['medium'] - after['medium'],
            'low_diff':    before['low']    - after['low'],
            'total_diff':  before['total']  - after['total']
        }
    return render_template('comparison.html',
                           before=before, after=after,
                           improvement=improvement)


@app.route('/risk-assessment')
@login_required
def risk_assessment():
    alerts = scan_data['active_alerts'].get('all', [])

    seen = set()
    vuln_list = []

    for alert in alerts:
        name = alert.get('alert', alert.get('name', 'Unknown'))
        if name in seen:
            continue
        seen.add(name)

        risk = get_risk_data(name)
        vuln_list.append({
            'name': name,
            'cvss_score': risk['cvss_score'],
            'attack_scenario': risk['attack_scenario'],
            'real_world_analogy': risk['real_world_analogy'],
            'what_attacker_can_do': risk['what_attacker_can_do'],
            'impact': risk['impact'],
            'likelihood': risk['likelihood'],
            'affected_assets': risk['affected_assets'],
            'risk_score': risk['risk_score'],
            'risk_level': risk['risk_level'],
            'urgency': risk['urgency']
        })

    vuln_list.sort(key=lambda x: x['risk_score'], reverse=True)

    counts = {
        'critical': sum(1 for v in vuln_list if v['risk_level'] == 'Critical'),
        'high':     sum(1 for v in vuln_list if v['risk_level'] == 'High'),
        'medium':   sum(1 for v in vuln_list if v['risk_level'] == 'Medium'),
        'low':      sum(1 for v in vuln_list if v['risk_level'] == 'Low'),
    }

    active = scan_data['active_alerts']
    overall = calculate_overall_risk(
        len(active.get('high', [])),
        len(active.get('medium', [])),
        len(active.get('low', []))
    )

    return render_template('risk_assessment.html',
                           vulns=vuln_list,
                           total=len(alerts),
                           vuln_count=len(vuln_list),
                           overall=overall,
                           counts=counts)


# ─── Scan History ───────────────────────────────────────
@app.route('/scan-history')
@login_required
def scan_history():
    conn = sqlite3.connect('scan_history.db')
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute('SELECT * FROM scan_results ORDER BY scan_date DESC')
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return render_template('scan_history.html', scans=rows)


@app.route('/scan-history/<int:scan_id>')
@login_required
def scan_history_detail(scan_id):
    conn = sqlite3.connect('scan_history.db')
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute('SELECT * FROM scan_results WHERE id = ?', (scan_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return redirect(url_for('scan_history'))
    scan = dict(row)
    try:
        scan['alerts'] = json.loads(scan['alerts_json']) if scan['alerts_json'] else []
    except Exception:
        scan['alerts'] = []
    return render_template('scan_history_detail.html', scan=scan)


# ─── Reports ─────────────────────────────────────────────
@app.route('/reports')
@login_required
def reports():
    files = []
    report_dir = 'reports'
    labels = {'html': 'HTML Report', 'json': 'JSON Export', 'xml': 'XML Report (ZAP)'}
    if os.path.isdir(report_dir):
        for fmt in ('html', 'json', 'xml'):
            fpath = os.path.join(report_dir, f'scan_report.{fmt}')
            if os.path.exists(fpath):
                files.append({
                    'format': fmt.upper(),
                    'label': labels[fmt],
                    'modified': datetime.datetime.fromtimestamp(os.path.getmtime(fpath)).strftime('%Y-%m-%d %H:%M:%S'),
                    'size_kb': round(os.path.getsize(fpath) / 1024, 1),
                })
    overall = calculate_overall_risk(
        len(scan_data['active_alerts'].get('high', [])),
        len(scan_data['active_alerts'].get('medium', [])),
        len(scan_data['active_alerts'].get('low', [])),
    )
    return render_template('reports.html', files=files, overall=overall,
                           total_findings=len(scan_data['active_alerts'].get('all', [])))


# ─── Settings ────────────────────────────────────────────
@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    message = None
    error = None
    if request.method == 'POST':
        zap_host = request.form.get('zap_host', '').strip()
        zap_port = request.form.get('zap_port', '').strip()
        default_target = request.form.get('default_target', '').strip()

        if zap_port and not zap_port.isdigit():
            error = 'ZAP port must be a number.'
        elif default_target and not is_valid_target_url(default_target):
            error = 'Default target must be a valid URL including http:// or https://.'
        else:
            if zap_host and zap_port:
                zap_helper.set_zap_connection(zap_host, int(zap_port))
            if default_target:
                zap_helper.set_target(default_target)
                app_state['target_url'] = default_target
            save_settings()
            message = 'Settings saved.'

    conn_info = zap_helper.get_zap_connection()
    return render_template('settings.html',
        zap_host=conn_info['host'], zap_port=conn_info['port'],
        default_target=zap_helper.get_target(),
        message=message, error=error,
    )


@app.route('/about')
@login_required
def about():
    return render_template('about.html')


from cyberfortress_app import app as app

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=os.environ.get('FLASK_DEBUG') == '1')
