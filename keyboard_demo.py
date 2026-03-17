"""
NeuroShield Demo Keyboard Controller
=====================================
Run this in a SECOND terminal while main.py is running.

Keys:
  1 — SNN: High Frequency Attack (spike rate → 200Hz)
  2 — SNN: Silence Attack
  3 — SNN: Slow Drift Attack
  4 — SNN: Timing Gap Attack
  5 — IoT: Value Injection (+999°C)
  6 — IoT: Below Range (-99°C)
  7 — IoT: DoS Flood
  8 — NET: Network Flood (simulated)
  9 — NET: Data Exfiltration (simulated)
  r — Reset all to normal
  q — Quit
"""

import sys, os, time, json, threading
import paho.mqtt.client as mqtt

sys.path.append(os.path.dirname(__file__))

try:
    from security.tls_config import get_mqtt_config, apply_mqtt_tls, tls_enabled
except ImportError:
    def get_mqtt_config(): return "localhost", 1883, False
    def apply_mqtt_tls(c): pass
    def tls_enabled(): return False

try:
    from network.network_monitor import NetworkAttackSimulator
    import queue as _Q
    _net_sim = NetworkAttackSimulator(ids_queue=_Q.Queue())
except Exception as e:
    _net_sim = None

MQTT_TOPIC  = "neuroshield/sensors/temperature"
SIGNAL_FILE = "/tmp/neuroshield_attack.json"

SNN_ATTACKS = {
    "1": ("high_frequency", {"input_rate": 200, "pattern": "burst"},  "SNN High Frequency (200Hz)"),
    "2": ("silence",        {"input_rate": 0,   "pattern": "silent"}, "SNN Silence Attack"),
    "3": ("slow_drift",     {"input_rate": 60,  "drift": True},       "SNN Slow Drift"),
    "4": ("timing_gap",     {"input_rate": 5,   "pattern": "sparse"}, "SNN Timing Gap"),
    "r": ("normal",         {},                                         "RESET — Normal"),
}

def write_signal(attack_mode, params=None):
    data = {"attack_mode": attack_mode, "params": params or {}, "timestamp": time.time()}
    with open(SIGNAL_FILE, "w") as f:
        json.dump(data, f)
    print(f"[DEMO] Signal → {attack_mode}")

def send_mqtt_attack(value, label):
    broker, port, use_tls = get_mqtt_config()
    client = mqtt.Client(client_id="demo_attacker",
                         callback_api_version=mqtt.CallbackAPIVersion.VERSION2)
    try:
        if use_tls:
            apply_mqtt_tls(client)
        client.connect(broker, port, 10)
        client.publish(MQTT_TOPIC, json.dumps({
            "device_id": "temp_sensor_1", "sensor_type": "temperature",
            "value": value, "unit": "celsius", "anomaly": True
        }))
        client.disconnect()
        print(f"[DEMO] MQTT attack: {label}")
    except Exception as e:
        print(f"[DEMO ERROR] {e}")

def send_dos_flood():
    broker, port, use_tls = get_mqtt_config()
    client = mqtt.Client(client_id="dos_attacker",
                         callback_api_version=mqtt.CallbackAPIVersion.VERSION2)
    try:
        if use_tls:
            apply_mqtt_tls(client)
        client.connect(broker, port, 10)
        client.loop_start()
        print("[DEMO] DoS flood — 30 messages...")
        for i in range(30):
            client.publish(MQTT_TOPIC, json.dumps({
                "device_id": "temp_sensor_1", "sensor_type": "temperature",
                "value": 22.0, "unit": "celsius", "anomaly": False
            }))
            time.sleep(0.05)
        client.loop_stop()
        client.disconnect()
        print("[DEMO] DoS flood complete.")
    except Exception as e:
        print(f"[DEMO ERROR] {e}")

def handle_key(key):
    if key in SNN_ATTACKS:
        mode, params, label = SNN_ATTACKS[key]
        print(f"\n[DEMO] → {label}")
        write_signal(mode, params)
    elif key == "5":
        print("\n[DEMO] → IoT Value Injection +999°C")
        send_mqtt_attack(999.0, "extreme high temp")
    elif key == "6":
        print("\n[DEMO] → IoT Value Injection -99°C")
        send_mqtt_attack(-99.0, "extreme low temp")
    elif key == "7":
        print("\n[DEMO] → IoT DoS Flood")
        threading.Thread(target=send_dos_flood, daemon=True).start()
    elif key == "8":
        print("\n[DEMO] → Network Flood (simulated)")
        if _net_sim:
            _net_sim.simulate_flood(duration=8)
        else:
            print("[DEMO] Network simulator unavailable")
    elif key == "9":
        print("\n[DEMO] → Data Exfiltration (simulated)")
        if _net_sim:
            _net_sim.simulate_exfiltration(duration=8)
        else:
            print("[DEMO] Network simulator unavailable")
    elif key == "q":
        print("\n[DEMO] Quitting...")
        write_signal("normal")
        os._exit(0)

def print_menu():
    tls = "[TLS]" if tls_enabled() else "[PLAIN]"
    print(f"\n{'─'*45}")
    print(f"  NEUROSHIELD ATTACK DEMO  {tls}")
    print(f"{'─'*45}")
    print("  1 — SNN: High Frequency Injection")
    print("  2 — SNN: Silence / Suppression")
    print("  3 — SNN: Slow Drift (mimicry)")
    print("  4 — SNN: Timing Gap Attack")
    print("  5 — IoT: Value Injection (+999°C)")
    print("  6 — IoT: Value Injection (-99°C)")
    print("  7 — IoT: DoS Message Flood")
    print("  8 — NET: Network Flood")
    print("  9 — NET: Data Exfiltration")
    print("  r — Reset to Normal")
    print("  q — Quit")
    print(f"{'─'*45}\n")

if __name__ == "__main__":
    print_menu()
    print("[DEMO] Input mode — type key and press Enter")
    while True:
        key = input("Key: ").strip().lower()
        handle_key(key)
