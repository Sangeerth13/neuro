import threading
import time
import sys
import os

# ── Startup banner ───────────────────────────────────────
print("""
╔═══════════════════════════════════════════╗
║         NeuroShield IDS v2.0              ║
║  Neuromorphic Intrusion Detection System  ║
║  + Network Traffic Monitoring             ║
╚═══════════════════════════════════════════╝
""")

# ── Database init ────────────────────────────────────────
from database.db_config import init_db
print("[MAIN] Initializing database...")
init_db()

# ── IDS Engine ───────────────────────────────────────────
from ids.ids_engine import IDSEngine
engine    = IDSEngine()
ids_queue = engine.get_queue()
engine.start()

# ── Webcam Module ────────────────────────────────────────
from webcam.webcam_capture import WebcamCapture
webcam = WebcamCapture(ids_queue=ids_queue)
webcam.start()

# ── SNN Simulator ────────────────────────────────────────
from neuromorphic.snn_simulator import SNNSimulator
snn = SNNSimulator(ids_queue=ids_queue)
snn.start()

# ── IoT Layer ────────────────────────────────────────────
from iot.iot_listener import IoTListener
from iot.virtual_sensors import VirtualSensors
from iot.iot_attack_simulator import IoTAttackSimulator

iot_listener = IoTListener(ids_queue=ids_queue)
sensors      = VirtualSensors()
iot_attacker = IoTAttackSimulator(sensors)

iot_listener.start()
time.sleep(1)
sensors.start()

# ── Network Monitor ──────────────────────────────────────
from network.network_monitor import NetworkMonitor
net_monitor = NetworkMonitor(ids_queue=ids_queue, interface="en0")
net_monitor.start()

# ── Cleanup Scheduler ────────────────────────────────────
from database.cleanup_scheduler import cleanup_old_logs
import schedule
schedule.every().day.at("00:00").do(cleanup_old_logs)
def run_scheduler():
    while True:
        schedule.run_pending()
        time.sleep(60)
scheduler_thread = threading.Thread(target=run_scheduler, daemon=True)
scheduler_thread.start()

# ── Dashboard ────────────────────────────────────────────
from dashboard.app import start_dashboard, set_iot_listener, set_ids_engine
set_iot_listener(iot_listener)
set_ids_engine(engine)

print("\n[MAIN] All modules running.")
print("[MAIN] Sources: SNN | Webcam | IoT | Network")
try:
    from security.tls_config import FLASK_PORT_TLS
    print(f"[MAIN] Dashboard → https://localhost:{FLASK_PORT_TLS}")
except Exception:
    print("[MAIN] Dashboard → http://localhost:5001")
print("[MAIN] Press Ctrl+C to stop.\n")

try:
    start_dashboard(host='0.0.0.0', port=5001, debug=False)
except KeyboardInterrupt:
    print("\n[MAIN] Shutting down...")
    webcam.stop()
    snn.stop()
    sensors.stop()
    iot_attacker.stop()
    iot_listener.stop()
    net_monitor.stop()
    engine.stop()
    print("[MAIN] NeuroShield stopped. Goodbye.")
    sys.exit(0)
