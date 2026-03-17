import threading
import time
import random

class IoTAttackSimulator:
    def __init__(self, sensors):
        self.sensors = sensors
        self.stop_event = threading.Event()
        self.thread = threading.Thread(
            target=self._attack_loop, daemon=True)

    def start(self):
        self.thread.start()
        print("[IOT ATTACK] Attack simulator started.")

    def stop(self):
        self.stop_event.set()
        self.thread.join(timeout=5)

    def _attack_loop(self):
        self.stop_event.wait(30)
        while not self.stop_event.is_set():
            normal_duration = random.randint(90, 120)
            print(f"[IOT ATTACK] Normal operation for {normal_duration}s...")
            self.stop_event.wait(normal_duration)
            if self.stop_event.is_set():
                break
            attack_duration = random.randint(10, 20)
            anomaly_temp = random.choice([999.0, -99.0, 150.0])
            print(f"[IOT ATTACK] >>> INJECTING value_injection: "
                  f"temp={anomaly_temp}C for {attack_duration}s <<<")
            self.sensors.inject_anomaly = True
            self.sensors.anomaly_value = anomaly_temp
            self.stop_event.wait(attack_duration)
            print("[IOT ATTACK] Attack ended — returning to normal.")
            self.sensors.inject_anomaly = False
            self.sensors.anomaly_value = None
