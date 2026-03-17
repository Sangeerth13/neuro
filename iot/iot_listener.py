import json
import time
import threading
from datetime import datetime
from collections import deque
import paho.mqtt.client as mqtt
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ids.readiness import readiness
from dashboard.log_manager import write_iot_log

# ── TLS config (graceful import) ──────────────────────────
try:
    from security.tls_config import get_mqtt_config, apply_mqtt_tls, tls_enabled
    _TLS_AVAILABLE = True
except ImportError:
    _TLS_AVAILABLE = False
    def get_mqtt_config(): return "localhost", 1883, False
    def apply_mqtt_tls(c): pass
    def tls_enabled(): return False

NORMAL_TEMP_MIN  = 15.0
NORMAL_TEMP_MAX  = 35.0
message_times    = deque(maxlen=20)


def calculate_frequency():
    if len(message_times) < 2:
        return 0.0
    elapsed = message_times[-1] - message_times[0]
    return round(len(message_times) / elapsed, 2) if elapsed > 0 else 0.0


def process_message(device_id, sensor_type, value, protocol, topic=""):
    message_times.append(time.time())
    freq         = calculate_frequency()
    anomaly_flag = False
    attack_type  = None

    if sensor_type == "temperature":
        if value < NORMAL_TEMP_MIN or value > NORMAL_TEMP_MAX:
            anomaly_flag = True
            attack_type  = "value_injection"

    if sensor_type == "motion" and value not in [0, 1]:
        anomaly_flag = True
        attack_type  = "value_injection"

    if freq > 50:
        anomaly_flag = True
        attack_type  = "dos_attack"

    write_iot_log(
        device_id=device_id, protocol=protocol, mqtt_topic=topic,
        payload=json.dumps({"value": value}),
        payload_size=len(str(value)), message_frequency=freq,
        anomaly_flag=anomaly_flag, attack_type=attack_type or "",
        connection_status="connected"
    )

    if anomaly_flag:
        print(f"[IOT LISTENER] ANOMALY | device={device_id} "
              f"| type={attack_type} | value={value} | freq={freq}/s")


class IoTListener:
    def __init__(self, ids_queue=None):
        self.ids_queue  = ids_queue
        self.stop_event = threading.Event()
        self.client     = mqtt.Client(
            client_id="iot_listener",
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2
        )
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message

    def _on_connect(self, client, userdata, flags, reason_code, properties):
        client.subscribe("neuroshield/sensors/#")
        tls_tag = "TLS" if tls_enabled() else "plain"
        print(f"[IOT LISTENER] Connected ({tls_tag}) — subscribed to all sensor topics.")
        readiness.mark_ready("mosquitto")

    def _on_message(self, client, userdata, msg):
        try:
            data = json.loads(msg.payload.decode())
            process_message(
                device_id=data.get("device_id", "unknown"),
                sensor_type=data.get("sensor_type", "unknown"),
                value=data.get("value", 0),
                protocol="mqtt",
                topic=msg.topic
            )
            if self.ids_queue:
                signal = {
                    "source":      "iot",
                    "source_layer":"iot",
                    "timestamp":   datetime.now().isoformat(),
                    "device_id":   data.get("device_id"),
                    "sensor_type": data.get("sensor_type"),
                    "value":       data.get("value"),
                    "message_frequency": calculate_frequency(),
                    "payload_size": len(msg.payload),
                    "protocol":    "mqtt",
                    "topic":       msg.topic,
                    "anomaly":     data.get("anomaly", False)
                }
                try:
                    self.ids_queue.put_nowait(signal)
                except Exception:
                    pass
        except Exception as e:
            print(f"[IOT LISTENER ERROR] {e}")

    def handle_http_sensor(self, data):
        process_message(
            device_id=data.get("device_id", "unknown"),
            sensor_type=data.get("sensor_type", "unknown"),
            value=data.get("value", 0),
            protocol="http"
        )

    def start(self):
        broker, port, use_tls = get_mqtt_config()
        if use_tls:
            try:
                apply_mqtt_tls(self.client)
                print(f"[IOT LISTENER] TLS enabled → connecting to {broker}:{port}")
            except Exception as e:
                print(f"[IOT LISTENER] TLS setup failed: {e} — falling back to plain")
                broker, port = "localhost", 1883
        else:
            print(f"[IOT LISTENER] Plain MQTT → connecting to {broker}:{port}")

        self.client.connect(broker, port, 60)
        self.client.loop_start()
        print("[IOT LISTENER] Listener started.")

    def stop(self):
        self.stop_event.set()
        self.client.loop_stop()
        self.client.disconnect()
        print("[IOT LISTENER] Listener stopped.")


if __name__ == "__main__":
    from iot.virtual_sensors import VirtualSensors
    listener = IoTListener()
    sensors  = VirtualSensors()
    listener.start()
    time.sleep(1)
    sensors.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sensors.stop()
        listener.stop()
