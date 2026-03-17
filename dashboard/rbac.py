"""
NeuroShield RBAC — Role Based Access Control
Three roles: admin, operator, viewer
"""
from flask import session, redirect, request, render_template_string
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3, os

DB = os.path.join(os.path.dirname(__file__), '..', 'database', 'neuroshield.db')

# ── Role permission matrix ────────────────────────────
PERMISSIONS = {
    'admin': [
        'view_dashboard',
        'view_alerts',
        'acknowledge_alerts',
        'export_data',
        'configure_thresholds',
        'manage_users',
        'view_health',
    ],
    'operator': [
        'view_dashboard',
        'view_alerts',
        'acknowledge_alerts',
        'export_data',
        'view_health',
    ],
    'viewer': [
        'view_dashboard',
        'view_alerts',
        'view_health',
    ],
}

# ── Default users ─────────────────────────────────────
DEFAULT_USERS = [
    {'username': 'admin',    'password': 'Admin@2024',    'role': 'admin'},
    {'username': 'operator', 'password': 'Operator@2024', 'role': 'operator'},
    {'username': 'viewer',   'password': 'Viewer@2024',   'role': 'viewer'},
]

# ── DB setup ──────────────────────────────────────────
def init_users_table():
    conn = sqlite3.connect(DB)
    cur  = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role     TEXT NOT NULL,
            created  TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS access_logs (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            username  TEXT,
            role      TEXT,
            action    TEXT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            ip        TEXT
        )
    """)
    # Insert default users if table empty
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        for u in DEFAULT_USERS:
            cur.execute(
                "INSERT INTO users (username, password, role) VALUES (?,?,?)",
                (u['username'], generate_password_hash(u['password']), u['role'])
            )
        print("[RBAC] Default users created — change passwords before production")
    conn.commit()
    conn.close()

# ── Auth helpers ──────────────────────────────────────
def get_user(username):
    conn = sqlite3.connect(DB)
    cur  = conn.cursor()
    cur.execute("SELECT username, password, role FROM users WHERE username=?",
                (username,))
    row = cur.fetchone()
    conn.close()
    if row:
        return {'username': row[0], 'password': row[1], 'role': row[2]}
    return None

def log_access(username, role, action):
    conn = sqlite3.connect(DB)
    cur  = conn.cursor()
    cur.execute(
        "INSERT INTO access_logs (username, role, action, ip) VALUES (?,?,?,?)",
        (username, role, action, request.remote_addr)
    )
    conn.commit()
    conn.close()

def has_permission(permission):
    role = session.get('role', '')
    return permission in PERMISSIONS.get(role, [])

# ── Decorators ────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user' not in session:
            return redirect('/login')
        return f(*args, **kwargs)
    return decorated

def require_permission(permission):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if 'user' not in session:
                return redirect('/login')
            if not has_permission(permission):
                return {
                    'error': 'Access denied',
                    'required': permission,
                    'your_role': session.get('role')
                }, 403
            log_access(session['user'], session['role'], permission)
            return f(*args, **kwargs)
        return decorated
    return decorator

# ── Login page ────────────────────────────────────────
LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
  <title>NeuroShield — Access Control</title>
  <link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@600;700&display=swap" rel="stylesheet">
  <style>
    *{margin:0;padding:0;box-sizing:border-box;}
    body{background:#040d14;display:flex;align-items:center;
         justify-content:center;height:100vh;
         font-family:'Share Tech Mono',monospace;}
    body::before{content:'';position:fixed;inset:0;
      background:repeating-linear-gradient(0deg,transparent,transparent 2px,
      rgba(0,0,0,0.03) 2px,rgba(0,0,0,0.03) 4px);pointer-events:none;}
    .box{background:#0a1e2e;border:1px solid #1a6a8a;
         padding:48px 40px;width:380px;border-radius:4px;
         box-shadow:0 0 40px rgba(0,212,255,0.08);}
    .logo{font-family:'Rajdhani',sans-serif;font-size:28px;font-weight:700;
          color:#00d4ff;text-align:center;letter-spacing:4px;
          text-shadow:0 0 20px rgba(0,212,255,0.4);margin-bottom:6px;}
    .sub{color:#6fa3be;text-align:center;font-size:10px;
         letter-spacing:2px;margin-bottom:32px;text-transform:uppercase;}
    .divider{height:1px;background:linear-gradient(90deg,transparent,
             #1a6a8a,transparent);margin-bottom:28px;}
    label{color:#6fa3be;font-size:10px;letter-spacing:2px;
          text-transform:uppercase;display:block;margin-bottom:6px;}
    input{width:100%;padding:11px 14px;background:#071520;
          border:1px solid #0e3a52;color:#e0f4ff;
          font-family:'Share Tech Mono';font-size:13px;
          margin-bottom:18px;border-radius:2px;transition:border 0.2s;}
    input:focus{outline:none;border-color:#00d4ff;
                box-shadow:0 0 8px rgba(0,212,255,0.15);}
    button{width:100%;padding:13px;background:transparent;
           border:1px solid #00d4ff;color:#00d4ff;
           font-family:'Share Tech Mono';font-size:12px;
           letter-spacing:3px;cursor:pointer;border-radius:2px;
           transition:all 0.2s;text-transform:uppercase;}
    button:hover{background:rgba(0,212,255,0.1);
                 box-shadow:0 0 15px rgba(0,212,255,0.2);}
    .error{color:#ff2d55;font-size:11px;text-align:center;
           margin-bottom:16px;padding:8px;
           border:1px solid rgba(255,45,85,0.3);
           background:rgba(255,45,85,0.05);}
    .roles{margin-top:24px;padding-top:20px;
           border-top:1px solid #0e3a52;}
    .role-item{display:flex;justify-content:space-between;
               padding:5px 0;font-size:10px;}
    .role-name{color:#6fa3be;letter-spacing:1px;}
    .role-badge{padding:2px 8px;border-radius:2px;font-size:9px;
                letter-spacing:1px;}
    .badge-admin{background:rgba(255,45,85,0.15);color:#ff2d55;
                 border:1px solid #ff2d55;}
    .badge-operator{background:rgba(255,140,0,0.15);color:#ff8c00;
                    border:1px solid #ff8c00;}
    .badge-viewer{background:rgba(0,255,136,0.12);color:#00ff88;
                  border:1px solid #00ff88;}
  </style>
</head>
<body>
  <div class='box'>
    <div class='logo'>NEUROSHIELD</div>
    <div class='sub'>Security Operations Center — Access Control</div>
    <div class='divider'></div>
    {% if error %}
    <div class='error'>⚠ {{ error }}</div>
    {% endif %}
    <form method='POST'>
      <label>Username</label>
      <input type='text' name='username' autofocus autocomplete='off'>
      <label>Password</label>
      <input type='password' name='password'>
      <button type='submit'>▶ Authenticate</button>
    </form>
    <div class='roles'>
      <div class='role-item'>
        <span class='role-name'>ADMIN — Full system access</span>
        <span class='role-badge badge-admin'>ADMIN</span>
      </div>
      <div class='role-item'>
        <span class='role-name'>OPERATOR — Monitor and respond</span>
        <span class='role-badge badge-operator'>OPS</span>
      </div>
      <div class='role-item'>
        <span class='role-name'>VIEWER — Read only access</span>
        <span class='role-badge badge-viewer'>VIEW</span>
      </div>
    </div>
  </div>
</body>
</html>
"""

def setup_rbac(app):
    app.secret_key = 'neuroshield_rbac_key_change_in_production'
    init_users_table()

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        error = None
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '')
            user = get_user(username)
            if user and check_password_hash(user['password'], password):
                session['user'] = username
                session['role'] = user['role']
                log_access(username, user['role'], 'login')
                print(f"[RBAC] Login: {username} ({user['role']}) "
                      f"from {request.remote_addr}")
                return redirect('/')
            error = 'Invalid credentials — access denied'
            print(f"[RBAC] Failed login attempt: {username} "
                  f"from {request.remote_addr}")
        return render_template_string(LOGIN_HTML, error=error)

    @app.route('/logout')
    def logout():
        user = session.get('user', 'unknown')
        role = session.get('role', 'unknown')
        log_access(user, role, 'logout')
        session.clear()
        return redirect('/login')
