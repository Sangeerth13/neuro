import threading
import time
import random
import json
import requests
import paho.mqtt.client as mqtt

# ── TLS config (graceful import) ──────────────────────────
try:
    from security.tls_config import get_mqtt_config, apply_mqtt_tls, tls_enabled
    _TLS_AVAILABLE = True
except ImportError:
    _TLS_AVAILABLE = False
    def get_mqtt_config(): return "localhost", 1883, False
    def apply_mqtt_tls(c): pass
    def tls_enabled(): return False

MQTT_TOPIC_TEMP = "neuroshield/sensors/temperature"
HTTP_ENDPOINT   = "http://localhost:5001/api/sensor"


class VirtualSensors:
    def __init__(self):
        self.stop_event    = threading.Event()
        self.inject_anomaly = False
        self.anomaly_value  = None

        self.mqtt_client = mqtt.Client(
            client_id="temp_sensor_1",
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2
        )
        self.temp_thread   = threading.Thread(
            target=self._temperature_loop, daemon=True)
        self.motion_thread = threading.Thread(
            target=self._motion_loop, daemon=True)

    def start(self):
        broker, port, use_tls = get_mqtt_config()
        try:
            if use_tls:
                apply_mqtt_tls(self.mqtt_client)
            print(f"[IOT] Sensors connected ({"TLS" if use_tls else "plain"}) → {broker}:{port}")
            self.mqtt_client.connect(broker, port, 60)
            self.mqtt_client.loop_start()
            self.temp_thread.start()
            self.motion_thread.start()
            print("[IOT] Virtual sensors started.")
        except Exception as e:
            print(f"[IOT ERROR] Could not connect to MQTT broker: {e}")

    def stop(self):
        self.stop_event.set()
        self.mqtt_client.loop_stop()
        self.mqtt_client.disconnect()
        print("[IOT] Virtual sensors stopped.")

    def _temperature_loop(self):
        while not self.stop_event.is_set():
            try:
                if self.inject_anomaly and self.anomaly_value is not None:
                    value  = self.anomaly_value
                    anomaly = True
                else:
                    value  = round(random.uniform(20.0, 25.0), 2)
                    anomaly = False

                payload = json.dumps({
                    "device_id":   "temp_sensor_1",
                    "sensor_type": "temperature",
                    "value":       value,
                    "unit":        "celsius",
                    "anomaly":     anomaly
                })
                self.mqtt_client.publish(MQTT_TOPIC_TEMP, payload)
                if anomaly: print(f"[IOT] MQTT ANOMALY temp={value}C")
            except Exception as e:
                print(f"[IOT ERROR] Temperature sensor: {e}")
            self.stop_event.wait(5)

    def _motion_loop(self):
        while not self.stop_event.is_set():
            try:
                if self.inject_anomaly:
                    value  = -1
                    anomaly = True
                else:
                    value  = random.choice([0, 0, 0, 1])
                    anomaly = False

                payload = {
                    "device_id":   "motion_sensor_1",
                    "sensor_type": "motion",
                    "value":       value,
                    "anomaly":     anomaly
                }
                try:
                    requests.post(HTTP_ENDPOINT, json=payload, timeout=2)
                    if anomaly: print(f"[IOT] HTTP ANOMALY motion={value}")
                except requests.exceptions.ConnectionError:
                    pass
            except Exception as e:
                print(f"[IOT ERROR] Motion sensor: {e}")
            self.stop_event.wait(10)
