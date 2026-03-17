"""
NeuroShield Readiness Gate
Tracks whether all components are ready before detection begins.
Detection, alerting, and dashboard updates are suppressed until ready.
"""

import time
import threading


class SystemReadiness:
    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._init()
            return cls._instance

    def _init(self):
        self.ready_flags = {
            'db':              False,
            'ids_engine':      False,
            'webcam':          False,
            'mosquitto':       False,
            'network_monitor': False,
        }
        self.start_time = time.time()
        self._lock = threading.Lock()
        self._ready_time = None

    def mark_ready(self, component):
        with self._lock:
            if component in self.ready_flags and not self.ready_flags[component]:
                self.ready_flags[component] = True
                print(f"[READY] ✓ {component}")
                if self.is_ready() and self._ready_time is None:
                    self._ready_time = time.time()
                    elapsed = round(self._ready_time - self.start_time, 1)
                    print(f"\n{'='*50}")
                    print(f"  NeuroShield FULLY OPERATIONAL")
                    print(f"  All systems ready in {elapsed}s")
                    print(f"  Detection and alerting now ACTIVE")
                    print(f"{'='*50}\n")

    def is_ready(self):
        return all(self.ready_flags.values())

    def get_status(self):
        ready = {k: v for k, v in self.ready_flags.items()}
        ready['all_ready'] = self.is_ready()
        ready['elapsed'] = round(time.time() - self.start_time, 1)
        return ready

    def wait_until_ready(self, timeout=300):
        """Block until system is ready or timeout reached."""
        start = time.time()
        while not self.is_ready():
            if time.time() - start > timeout:
                print("[READY] WARNING: Timeout waiting for system ready.")
                return False
            time.sleep(0.5)
        return True


# Global singleton
readiness = SystemReadiness()
