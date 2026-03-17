import queue
import threading
import time
from datetime import datetime
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from ids.rule_based_detector import check_rules
from ids.statistical_detector import check_statistical, update_baseline
# ML detector removed — detection handled by rules + statistics
from ids.threat_classifier import classify_threat
from ids.alert_manager import create_alert
from ids.readiness import readiness
from ids.adaptive_response import AdaptiveResponse
from dashboard.log_manager import write_anomaly_log, write_health_log

MAX_QUEUE_SIZE = 1000
BASELINE_WINDOW = 300  # 5 minutes of normal data before ML trains


class IDSEngine:
    def __init__(self):
        self.signal_queue = queue.Queue(maxsize=MAX_QUEUE_SIZE)
        self.stop_event = threading.Event()
        self.thread = threading.Thread(
            target=self._processing_loop, daemon=True
        )
        self.start_time = time.time()
        self.false_positive_count = 0
        self.total_processed = 0
        self.alert_count = 0
        self.adaptive = AdaptiveResponse()
        self._last_alert_time = {}

    def get_queue(self):
        """Returns the shared input queue for all modules."""
        return self.signal_queue

    def start(self):
        self.thread.start()
        # Health logger runs every 60 seconds
        self._health_thread = threading.Thread(
            target=self._health_loop, daemon=True
        )
        self._health_thread.start()
        print("[IDS] Engine started.")
        readiness.mark_ready("ids_engine")

    def stop(self):
        self.stop_event.set()
        self.thread.join(timeout=5)
        print("[IDS] Engine stopped.")

    def _processing_loop(self):
        print("[IDS] Processing loop active. Waiting for signals...")
        while not self.stop_event.is_set():
            try:
                signal = self.signal_queue.get(timeout=1.0)
                self._process_signal(signal)
                self.total_processed += 1
            except queue.Empty:
                continue
            except Exception as e:
                print(f"[IDS ERROR] {e}")

    def _process_signal(self, signal):
        # Readiness gate — no alerts until all systems ready
        if not readiness.is_ready():
            return

        # Normalize source key — signals use 'source', components expect 'source_layer'
        source = signal.get("source_layer", signal.get("source", "unknown"))
        signal["source_layer"] = source  # ensure both keys exist

        # ── Layer 1: Rule-based detection ──────────────────────
        rule_flagged, rule_attack, rule_severity, rule_name = \
            check_rules(signal)

        # ── Layer 2: Statistical detection ─────────────────────
        (stat_flagged, z_score, iqr_breach,
         stat_severity, baseline_val) = check_statistical(signal)

        # Update baseline with this reading
        if not rule_flagged:
            update_baseline(source, signal)

        # ── Combine decisions (rules + statistics) ─────────────
        confidence = 0.0
        model_used = 'none'
        is_anomaly = rule_flagged or stat_flagged

        if not is_anomaly:
            return  # clean signal — no action needed

        # Get observed value for logging
        observed = (signal.get("spike_rate") or
                    signal.get("motion_score") or
                    signal.get("value") or 0.0)

        # Log anomaly regardless of final threat decision
        write_anomaly_log(
            source_layer=source,
            observed_value=float(observed),
            baseline_value=float(baseline_val),
            z_score=float(z_score),
            iqr_breach=iqr_breach,
            severity=rule_severity or stat_severity or "low",
            passed_to_ml=False
        )

        # ── Classify and alert ──────────────────────────────────
        attack_type, severity = classify_threat(
            signal, rule_attack, rule_severity
        )

        anomaly_score = round(z_score / 10.0, 4)

        # Layer 4 — Adaptive cooldown and response
        should, severity, reason = self.adaptive.should_alert(source, severity)
        if not should:
            return
        self.adaptive.record_alert(source)
        self.alert_count += 1
        if reason != 'normal':
            print(f"[ADAPTIVE] {source}: {reason} → severity={severity}")
        create_alert(
            signal=signal,
            attack_type=attack_type,
            severity=severity,
            anomaly_score=anomaly_score,
            confidence=confidence,
            model_used=model_used
        )

    def _health_loop(self):
        """Logs system health every 60 seconds."""
        import psutil
        while not self.stop_event.is_set():
            try:
                cpu = psutil.cpu_percent(interval=1)
                mem = psutil.virtual_memory().percent
                uptime = int(time.time() - self.start_time)
                write_health_log(
                    cpu_usage=cpu,
                    memory_usage=mem,
                    inference_time_ms=0.0,
                    false_positive_count=self.false_positive_count,
                    ids_uptime_seconds=uptime,
                    baseline_last_updated=datetime.now().isoformat()
                )
            except Exception as e:
                print(f"[IDS HEALTH ERROR] {e}")
            time.sleep(5)


if __name__ == "__main__":
    import time as t

    print("[IDS] Running standalone test — press Ctrl+C to stop.")
    engine = IDSEngine()
    q = engine.get_queue()
    engine.start()

    # Feed test signals manually
    test_signals = [
        # Normal SNN signal
        {"source": "snn", "neuron_id": 1, "spike_rate": 62.0,
         "inter_spike_interval": 16.0, "spike_amplitude": 0.8,
         "firing_pattern": "regular", "attack_injected": None},
        # Attack SNN signal
        {"source": "snn", "neuron_id": 2, "spike_rate": 180.0,
         "inter_spike_interval": 5.0, "spike_amplitude": 0.9,
         "firing_pattern": "burst", "attack_injected": "high_frequency"},
        # Normal webcam signal
        {"source": "webcam", "frame_number": 100, "motion_score": 5.0,
         "intrusion_flag": False, "contour_count": 0, "motion_area": 0},
        # Intrusion webcam signal
        {"source": "webcam", "frame_number": 101, "motion_score": 88.0,
         "intrusion_flag": True, "contour_count": 3, "motion_area": 9000},
        # Normal IoT signal
        {"source": "iot", "device_id": "temp_sensor_1",
         "sensor_type": "temperature", "value": 22.5,
         "message_frequency": 0.2, "payload_size": 12, "anomaly": False},
        # Attack IoT signal
        {"source": "iot", "device_id": "temp_sensor_1",
         "sensor_type": "temperature", "value": 999.0,
         "message_frequency": 0.2, "payload_size": 12, "anomaly": True},
    ]

    print("\n[IDS] Feeding test signals...\n")
    for sig in test_signals:
        q.put(sig)
        t.sleep(0.5)

    t.sleep(3)
    print(f"\n[IDS] Total processed: {engine.total_processed}")
    print(f"[IDS] Total alerts: {engine.alert_count}")
    engine.stop()
# Patch applied at bottom — monkey-patch cooldown into _process_signal
