from dashboard.rbac import setup_rbac, login_required, require_permission
import logging
log = logging.getLogger("werkzeug")
log.setLevel(logging.ERROR)
from flask import Flask, render_template, jsonify, session
from flask_socketio import SocketIO
import threading
import time
import sys
import os
try:
    import psutil
    _HAS_PSUTIL = True
except ImportError:
    _HAS_PSUTIL = False
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
_ids_engine_ref = None  # set by main.py so dashboard can read live counters

# ── TLS setup (must be defined before start_dashboard references it) ──
try:
    from security.tls_config import get_flask_ssl_context, FLASK_PORT_TLS
    _ssl_context = get_flask_ssl_context()
except Exception:
    _ssl_context = None
    FLASK_PORT_TLS = 5443
from dashboard.log_manager import (
    get_recent_threats, get_recent_spikes,
    get_recent_iot, get_health_snapshot
)

app = Flask(__name__)
app.config['SECRET_KEY'] = 'neuroshield_secret'
socketio = SocketIO(app, cors_allowed_origins="*",
                    async_mode='threading')
setup_rbac(app)

# Global reference to IoT listener (set by main.py)
iot_listener = None


def set_iot_listener(listener):
    global iot_listener
    iot_listener = listener


def set_ids_engine(engine):
    global _ids_engine_ref
    _ids_engine_ref = engine


@app.route('/api/me')
@login_required
def api_me():
    return jsonify({
        'user': session.get('user', ''),
        'role': session.get('role', '')
    })


@app.route('/api/live-health')
@login_required
def live_health():
    return jsonify(_build_health())


@app.route('/')
@login_required
def index():
    return render_template('dashboard.html')


_start_time = time.time()


def _build_health():
    """Build a fresh health dict — uses psutil directly for real-time CPU/mem."""
    h = {}
    if _HAS_PSUTIL:
        h['cpu_usage']        = round(psutil.cpu_percent(interval=None), 1)
        h['memory_usage']     = round(psutil.virtual_memory().percent, 1)
    uptime_src = _ids_engine_ref.start_time if _ids_engine_ref else _start_time
    h['ids_uptime_seconds']   = int(time.time() - uptime_src)
    h['false_positive_count'] = getattr(_ids_engine_ref, 'false_positive_count', 0) if _ids_engine_ref else 0
    h['total_processed']      = getattr(_ids_engine_ref, 'total_processed', 0) if _ids_engine_ref else 0
    return h


def push_live_data():
    """Background thread — pushes fresh data to all clients every 2 seconds."""
    while True:
        try:
            socketio.emit('alerts_update', get_recent_threats(50))
            socketio.emit('spikes_update',  get_recent_spikes(60))
            socketio.emit('iot_update',     get_recent_iot(20))
            socketio.emit('health_update',  _build_health())
        except Exception as e:
            print(f"[PUSH ERROR] {e}")
        time.sleep(2)


def start_dashboard(host='0.0.0.0', port=5001, debug=False):
    from dashboard.api_routes import api
    app.register_blueprint(api)
    t = threading.Thread(target=push_live_data, daemon=True)
    t.start()
    if _ssl_context:
        print(f"[DASHBOARD] HTTPS enabled → https://{host}:{FLASK_PORT_TLS}")
        socketio.run(app, host=host, port=FLASK_PORT_TLS,
                     ssl_context=_ssl_context,
                     debug=debug, allow_unsafe_werkzeug=True)
    else:
        print(f"[DASHBOARD] HTTP mode → http://{host}:{port}")
        socketio.run(app, host=host, port=port,
                     debug=debug, allow_unsafe_werkzeug=True)


if __name__ == '__main__':
    from dashboard.api_routes import api
    app.register_blueprint(api)
    t = threading.Thread(target=push_live_data, daemon=True)
    t.start()
    print("[DASHBOARD] Running standalone — http://localhost:5001")
    socketio.run(app, host='0.0.0.0', port=5001,
                 debug=False, allow_unsafe_werkzeug=True)

