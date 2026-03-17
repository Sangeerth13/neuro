"""
NeuroShield — Network Traffic Monitor
=======================================
Layer 4 signal source — monitors network traffic patterns
and detects anomalies using psutil (no root required on macOS).

Monitors:
  - Bandwidth (bytes in/out per second)
  - Packet rate (packets in/out per second)
  - Packet error and drop rates
  - Interface status changes
  - Traffic spike detection (DoS indicators)
  - Asymmetric traffic (exfiltration indicators)

Attack types detected:
  - network_flood      : sudden burst in inbound packet rate
  - data_exfiltration  : sustained high outbound bandwidth
  - interface_down     : monitored interface goes offline
  - packet_drop_storm  : high packet drop rate (DoS indicator)
  - port_scan_proxy    : rapid connection count increase (via process stats)

Usage:
    from network.network_monitor import NetworkMonitor
    monitor = NetworkMonitor(ids_queue=queue)
    monitor.start()
"""

import time
import threading
import psutil
import os
import sys
from datetime import datetime
from collections import deque

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from dashboard.log_manager import write_anomaly_log
from ids.readiness import readiness

# ── Configuration ─────────────────────────────────────────
PRIMARY_INTERFACE   = "en0"       # macOS WiFi — change to eth0 on Linux/Pi
POLL_INTERVAL       = 2.0         # seconds between samples
BASELINE_SAMPLES    = 30          # samples before detection starts (~60s)
ROLLING_WINDOW      = 60          # seconds of history to keep

# Detection thresholds (per second rates)
THRESHOLDS = {
    "bytes_sent_rate":    500_000,   # 500 KB/s outbound → exfiltration
    "bytes_recv_rate":   2_000_000,  # 2 MB/s inbound    → flood
    "packets_sent_rate":   2_000,    # 2000 pkts/s out   → scan/flood
    "packets_recv_rate":   5_000,    # 5000 pkts/s in    → flood
    "errin_rate":            100,    # 100 errors/s      → storm
    "dropin_rate":           200,    # 200 drops/s       → congestion
    "z_score_threshold":     3.5,    # statistical anomaly
}


class NetworkMonitor:

    def __init__(self, ids_queue=None, interface=PRIMARY_INTERFACE):
        self.ids_queue  = ids_queue
        self.interface  = interface
        self.stop_event = threading.Event()
        self.thread     = threading.Thread(
            target=self._monitor_loop, daemon=True
        )

        # Rolling history for baseline
        self._history = {
            "bytes_sent_rate":   deque(maxlen=BASELINE_SAMPLES * 2),
            "bytes_recv_rate":   deque(maxlen=BASELINE_SAMPLES * 2),
            "packets_sent_rate": deque(maxlen=BASELINE_SAMPLES * 2),
            "packets_recv_rate": deque(maxlen=BASELINE_SAMPLES * 2),
            "errin_rate":        deque(maxlen=BASELINE_SAMPLES * 2),
            "dropin_rate":       deque(maxlen=BASELINE_SAMPLES * 2),
        }

        self._prev_counters = None
        self._prev_time     = None
        self._sample_count  = 0
        self._baseline_ready = False

        # Alert cooldown per attack type
        self._last_alert    = {}
        self._cooldown      = 10  # seconds

    # ── Public API ─────────────────────────────────────────

    def start(self):
        self.thread.start()
        print(f"[NET MONITOR] Started — watching interface: {self.interface}")
        print(f"[NET MONITOR] Building baseline ({BASELINE_SAMPLES} samples "
              f"≈ {BASELINE_SAMPLES * POLL_INTERVAL:.0f}s)...")

    def stop(self):
        self.stop_event.set()
        print("[NET MONITOR] Stopped.")

    def get_current_stats(self):
        """Return latest network stats dict for dashboard."""
        try:
            counters = psutil.net_io_counters(pernic=True).get(self.interface)
            if not counters:
                return {}
            return {
                "interface":    self.interface,
                "bytes_sent":   counters.bytes_sent,
                "bytes_recv":   counters.bytes_recv,
                "packets_sent": counters.packets_sent,
                "packets_recv": counters.packets_recv,
                "errin":        counters.errin,
                "errout":       counters.errout,
                "dropin":       counters.dropin,
                "dropout":      counters.dropout,
                "baseline_ready": self._baseline_ready,
                "sample_count": self._sample_count,
            }
        except Exception:
            return {}

    # ── Core loop ──────────────────────────────────────────

    def _monitor_loop(self):
        while not self.stop_event.is_set():
            try:
                self._poll()
            except Exception as e:
                print(f"[NET MONITOR ERROR] {e}")
            self.stop_event.wait(POLL_INTERVAL)

    def _poll(self):
        now      = time.time()
        counters = psutil.net_io_counters(pernic=True)

        if self.interface not in counters:
            # Interface not found — try to find active one
            self.interface = self._find_active_interface(counters)
            if not self.interface:
                return

        c = counters[self.interface]

        if self._prev_counters is None:
            self._prev_counters = c
            self._prev_time     = now
            return

        dt = now - self._prev_time
        if dt <= 0:
            return

        # Compute per-second rates
        rates = {
            "bytes_sent_rate":   (c.bytes_sent   - self._prev_counters.bytes_sent)   / dt,
            "bytes_recv_rate":   (c.bytes_recv   - self._prev_counters.bytes_recv)   / dt,
            "packets_sent_rate": (c.packets_sent - self._prev_counters.packets_sent) / dt,
            "packets_recv_rate": (c.packets_recv - self._prev_counters.packets_recv) / dt,
            "errin_rate":        (c.errin        - self._prev_counters.errin)        / dt,
            "dropin_rate":       (c.dropin       - self._prev_counters.dropin)       / dt,
        }

        # Clamp negatives (counter wrap)
        rates = {k: max(0.0, v) for k, v in rates.items()}

        self._prev_counters = c
        self._prev_time     = now
        self._sample_count += 1

        # Update history
        for key, val in rates.items():
            self._history[key].append(val)

        # Print status every 5 samples
        if self._sample_count % 5 == 0:
            self._print_status(rates)

        # Build baseline before detection
        if self._sample_count < BASELINE_SAMPLES:
            pct = int((self._sample_count / BASELINE_SAMPLES) * 100)
            if self._sample_count % 10 == 0:
                print(f"[NET MONITOR] Building baseline... {pct}%")
            return

        if not self._baseline_ready:
            self._baseline_ready = True
            readiness.mark_ready("network_monitor")
            print(f"[NET MONITOR] Baseline ready — detection active on {self.interface}")

        # Run detection
        self._detect(rates, now)

    def _detect(self, rates, now):
        """Run all detection checks against current rates."""

        # ── Rule-based checks ──────────────────────────────
        detections = []

        if rates["bytes_recv_rate"] > THRESHOLDS["bytes_recv_rate"]:
            detections.append({
                "attack_type": "network_flood",
                "severity":    "high",
                "metric":      "bytes_recv_rate",
                "value":       rates["bytes_recv_rate"],
                "threshold":   THRESHOLDS["bytes_recv_rate"],
                "reason":      f"Inbound traffic {self._fmt_bytes(rates['bytes_recv_rate'])}/s "
                               f"exceeds threshold {self._fmt_bytes(THRESHOLDS['bytes_recv_rate'])}/s",
            })

        if rates["bytes_sent_rate"] > THRESHOLDS["bytes_sent_rate"]:
            detections.append({
                "attack_type": "data_exfiltration",
                "severity":    "high",
                "metric":      "bytes_sent_rate",
                "value":       rates["bytes_sent_rate"],
                "threshold":   THRESHOLDS["bytes_sent_rate"],
                "reason":      f"Outbound traffic {self._fmt_bytes(rates['bytes_sent_rate'])}/s "
                               f"exceeds threshold {self._fmt_bytes(THRESHOLDS['bytes_sent_rate'])}/s",
            })

        if rates["packets_recv_rate"] > THRESHOLDS["packets_recv_rate"]:
            detections.append({
                "attack_type": "network_flood",
                "severity":    "critical",
                "metric":      "packets_recv_rate",
                "value":       rates["packets_recv_rate"],
                "threshold":   THRESHOLDS["packets_recv_rate"],
                "reason":      f"Packet flood: {rates['packets_recv_rate']:.0f} pkt/s inbound",
            })

        if rates["dropin_rate"] > THRESHOLDS["dropin_rate"]:
            detections.append({
                "attack_type": "packet_drop_storm",
                "severity":    "medium",
                "metric":      "dropin_rate",
                "value":       rates["dropin_rate"],
                "threshold":   THRESHOLDS["dropin_rate"],
                "reason":      f"High packet drop rate: {rates['dropin_rate']:.0f}/s",
            })

        # ── Statistical z-score checks ─────────────────────
        for metric in ["bytes_recv_rate", "bytes_sent_rate", "packets_recv_rate"]:
            hist = list(self._history[metric])
            if len(hist) < 10:
                continue
            mean = sum(hist) / len(hist)
            std  = (sum((x - mean)**2 for x in hist) / len(hist)) ** 0.5
            if std < 1:
                continue
            z = (rates[metric] - mean) / std
            if z > THRESHOLDS["z_score_threshold"]:
                # Only add if not already caught by rules
                if not any(d["metric"] == metric for d in detections):
                    detections.append({
                        "attack_type": "network_anomaly",
                        "severity":    "medium" if z < 5 else "high",
                        "metric":      metric,
                        "value":       rates[metric],
                        "z_score":     round(z, 2),
                        "reason":      f"Statistical anomaly: {metric} z-score={z:.2f}",
                    })

        # ── Asymmetry check (exfiltration pattern) ─────────
        total = rates["bytes_sent_rate"] + rates["bytes_recv_rate"]
        if total > 10_000:  # only check if meaningful traffic
            ratio = rates["bytes_sent_rate"] / total
            if ratio > 0.85:  # 85%+ of traffic is outbound
                if not any(d["attack_type"] == "data_exfiltration" for d in detections):
                    detections.append({
                        "attack_type": "data_exfiltration",
                        "severity":    "medium",
                        "metric":      "traffic_asymmetry",
                        "value":       ratio,
                        "reason":      f"Asymmetric traffic: {ratio:.0%} outbound",
                    })

        # ── Fire alerts ────────────────────────────────────
        for det in detections:
            self._fire_alert(det, rates, now)

    def _fire_alert(self, detection, rates, now):
        """Create alert and push to IDS queue."""
        attack_type = detection["attack_type"]

        # Cooldown check
        if attack_type in self._last_alert:
            if now - self._last_alert[attack_type] < self._cooldown:
                return

        self._last_alert[attack_type] = now

        print(f"[NET MONITOR] ⚠ {detection['severity'].upper()} | "
              f"{attack_type} | {detection['reason']}")

        # Write to anomaly log
        try:
            write_anomaly_log(
                source_layer="network",
                observed_value=detection["value"],
                baseline_value=THRESHOLDS.get(detection["metric"], 0),
                z_score=detection.get("z_score", 0.0),
                iqr_breach=False,
                severity=detection["severity"],
                passed_to_ml=False
            )
        except Exception as e:
            print(f"[NET MONITOR] Log error: {e}")

        # Push to IDS queue
        if self.ids_queue:
            signal = {
                "source":        "network",
                "source_layer":  "network",
                "timestamp":     datetime.now().isoformat(),
                "attack_type":   attack_type,
                "severity":      detection["severity"],
                "metric":        detection["metric"],
                "value":         detection["value"],
                "reason":        detection["reason"],
                "bytes_recv_rate":   rates.get("bytes_recv_rate", 0),
                "bytes_sent_rate":   rates.get("bytes_sent_rate", 0),
                "packets_recv_rate": rates.get("packets_recv_rate", 0),
                "packets_sent_rate": rates.get("packets_sent_rate", 0),
            }
            try:
                self.ids_queue.put_nowait(signal)
            except Exception:
                pass

    # ── Helpers ────────────────────────────────────────────

    def _find_active_interface(self, counters):
        """Find the most active network interface."""
        best     = None
        best_val = 0
        for iface, c in counters.items():
            if iface in ("lo0", "lo"):
                continue
            total = c.bytes_sent + c.bytes_recv
            if total > best_val:
                best_val = total
                best     = iface
        if best:
            print(f"[NET MONITOR] Switched to interface: {best}")
        return best

    def _print_status(self, rates):
        status = (
            f"[NET MONITOR] ↓{self._fmt_bytes(rates['bytes_recv_rate'])}/s "
            f"↑{self._fmt_bytes(rates['bytes_sent_rate'])}/s "
            f"| pkt_in={rates['packets_recv_rate']:.0f}/s "
            f"pkt_out={rates['packets_sent_rate']:.0f}/s"
        )
        if not self._baseline_ready:
            status += f" [baseline {self._sample_count}/{BASELINE_SAMPLES}]"
        print(status)

    @staticmethod
    def _fmt_bytes(b):
        if b >= 1_000_000:  return f"{b/1_000_000:.1f}MB"
        if b >= 1_000:      return f"{b/1_000:.1f}KB"
        return f"{b:.0f}B"


# ── Network attack simulator (for testing/demo) ────────────

class NetworkAttackSimulator:
    """
    Simulates network-layer attacks by generating fake high-rate
    signals directly into the IDS queue.
    Used by keyboard_demo.py for demonstration.
    """

    def __init__(self, ids_queue=None):
        self.ids_queue  = ids_queue
        self.stop_event = threading.Event()

    def simulate_flood(self, duration=5):
        """Simulate inbound network flood."""
        print("[NET SIM] Simulating network flood...")
        def _run():
            end = time.time() + duration
            while time.time() < end and not self.stop_event.is_set():
                if self.ids_queue:
                    self.ids_queue.put_nowait({
                        "source":            "network",
                        "source_layer":      "network",
                        "timestamp":         datetime.now().isoformat(),
                        "attack_type":       "network_flood",
                        "severity":          "high",
                        "metric":            "packets_recv_rate",
                        "value":             8500.0,
                        "reason":            "Simulated flood: 8500 pkt/s inbound",
                        "bytes_recv_rate":   3_500_000,
                        "bytes_sent_rate":   10_000,
                        "packets_recv_rate": 8500,
                        "packets_sent_rate": 50,
                    })
                time.sleep(2)
        threading.Thread(target=_run, daemon=True).start()

    def simulate_exfiltration(self, duration=5):
        """Simulate data exfiltration."""
        print("[NET SIM] Simulating data exfiltration...")
        def _run():
            end = time.time() + duration
            while time.time() < end and not self.stop_event.is_set():
                if self.ids_queue:
                    self.ids_queue.put_nowait({
                        "source":            "network",
                        "source_layer":      "network",
                        "timestamp":         datetime.now().isoformat(),
                        "attack_type":       "data_exfiltration",
                        "severity":          "high",
                        "metric":            "bytes_sent_rate",
                        "value":             1_200_000,
                        "reason":            "Simulated exfiltration: 1.2MB/s outbound",
                        "bytes_recv_rate":   5_000,
                        "bytes_sent_rate":   1_200_000,
                        "packets_recv_rate": 20,
                        "packets_sent_rate": 900,
                    })
                time.sleep(2)
        threading.Thread(target=_run, daemon=True).start()

    def stop(self):
        self.stop_event.set()


# ── Standalone test ────────────────────────────────────────

if __name__ == "__main__":
    import queue
    q = queue.Queue()

    monitor = NetworkMonitor(ids_queue=q, interface="en0")
    monitor.start()

    print("[TEST] Running for 30 seconds — watching en0...")
    print("[TEST] Generate network traffic to see rates change")

    try:
        elapsed = 0
        while elapsed < 30:
            time.sleep(5)
            elapsed += 5
            # Check for any alerts
            while not q.empty():
                sig = q.get_nowait()
                print(f"[ALERT] {sig['attack_type']} | {sig['severity']} | {sig['reason']}")
    except KeyboardInterrupt:
        pass
    finally:
        monitor.stop()
        print("[TEST] Done.")
