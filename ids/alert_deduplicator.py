"""
NeuroShield — Alert Deduplication
===================================
Groups repeated identical alerts into a single incident with a count.
Prevents alert fatigue — the tendency for operators to ignore alerts
because there are too many identical ones.

How it works:
  - Each alert has a "dedup key" = attack_type + source_layer
  - If the same key fires again within DEDUP_WINDOW seconds,
    it increments the count instead of creating a new alert
  - After DEDUP_WINDOW seconds of silence, the incident is "closed"
    and the next alert starts a fresh incident

Integration:
  - Wraps alert_manager.create_alert()
  - Drop-in replacement — same interface, smarter behaviour
"""

import time
import threading
from collections import defaultdict
from datetime import datetime
import sys, os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))


# ── Configuration ──────────────────────────────────────────
DEDUP_WINDOW    = 30   # seconds — group alerts within this window
MAX_WINDOW      = 300  # seconds — force-close incident after 5 minutes
SUMMARY_EVERY   = 5    # print summary every N duplicates


class Incident:
    """Represents a group of deduplicated alerts."""

    def __init__(self, alert):
        self.attack_type    = alert["attack_type"]
        self.source_layer   = alert["source_layer"]
        self.severity       = alert["severity"]
        self.first_seen     = alert["timestamp"]
        self.last_seen      = alert["timestamp"]
        self.first_alert_id = alert["alert_id"]
        self.count          = 1
        self.peak_confidence= alert.get("confidence", 0)
        self.peak_severity  = alert["severity"]
        self._start_time    = time.time()

    @property
    def dedup_key(self):
        return f"{self.attack_type}:{self.source_layer}"

    def update(self, alert):
        """Merge a duplicate alert into this incident."""
        self.count      += 1
        self.last_seen   = alert["timestamp"]

        # Track peak confidence
        if alert.get("confidence", 0) > self.peak_confidence:
            self.peak_confidence = alert["confidence"]

        # Track peak severity
        order = ["low", "medium", "high", "critical"]
        if order.index(alert["severity"]) > order.index(self.peak_severity):
            self.peak_severity = alert["severity"]

    def is_expired(self, now=None):
        now = now or time.time()
        age = now - self._start_time
        return age > MAX_WINDOW

    def to_dict(self):
        return {
            "incident_id":    self.first_alert_id,
            "attack_type":    self.attack_type,
            "source_layer":   self.source_layer,
            "severity":       self.peak_severity,
            "first_seen":     self.first_seen,
            "last_seen":      self.last_seen,
            "count":          self.count,
            "peak_confidence":round(self.peak_confidence, 3),
            "status":         "active",
        }

    def summary_line(self):
        icon = {"critical":"🔴","high":"🟠","medium":"🟡","low":"🟢"}.get(
            self.peak_severity, "⚪")
        return (f"[INCIDENT] {icon} {self.peak_severity.upper()} | "
                f"{self.attack_type} | source={self.source_layer} | "
                f"count={self.count} | first={self.first_seen[11:19]} "
                f"last={self.last_seen[11:19]}")


class AlertDeduplicator:
    """
    Drop-in wrapper around alert creation.
    Maintains active incidents and deduplicates repeated alerts.
    """

    def __init__(self):
        self._lock            = threading.Lock()
        self._active          = {}        # dedup_key → Incident
        self._closed          = []        # list of closed Incident dicts
        self._last_seen       = {}        # dedup_key → timestamp (float)
        self._total_raw       = 0         # total alerts received
        self._total_deduplicated = 0      # alerts suppressed as duplicates
        self._total_incidents = 0         # distinct incidents created

    def process(self, alert):
        """
        Process an alert through deduplication.

        Returns:
            (is_new, incident) — is_new=True means first occurrence,
                                  is_new=False means duplicate suppressed
        """
        key = f"{alert['attack_type']}:{alert['source_layer']}"
        now = time.time()

        with self._lock:
            self._total_raw += 1

            # Check if active incident exists and is still within window
            if key in self._active:
                incident = self._active[key]
                last     = self._last_seen.get(key, 0)
                age      = now - last

                if age <= DEDUP_WINDOW and not incident.is_expired(now):
                    # Duplicate — update incident, suppress alert
                    incident.update(alert)
                    self._last_seen[key] = now
                    self._total_deduplicated += 1

                    # Print summary at intervals
                    if incident.count % SUMMARY_EVERY == 0:
                        print(f"[DEDUP] Suppressed {incident.count} duplicates "
                              f"— {incident.summary_line()}")

                    return False, incident
                else:
                    # Window expired — close old incident, start new one
                    self._close_incident(key)

            # New incident
            incident = Incident(alert)
            self._active[key]      = incident
            self._last_seen[key]   = now
            self._total_incidents += 1

            return True, incident

    def get_active_incidents(self):
        """Return all currently active incidents as list of dicts."""
        with self._lock:
            now = time.time()
            # Auto-close expired incidents
            expired = [k for k, inc in self._active.items()
                       if inc.is_expired(now)]
            for k in expired:
                self._close_incident(k)
            return [inc.to_dict() for inc in self._active.values()]

    def get_closed_incidents(self, limit=50):
        """Return recently closed incidents."""
        with self._lock:
            return self._closed[-limit:]

    def get_stats(self):
        """Return deduplication statistics."""
        with self._lock:
            suppression_rate = (
                self._total_deduplicated / self._total_raw
                if self._total_raw > 0 else 0
            )
            return {
                "total_raw_alerts":      self._total_raw,
                "total_deduplicated":    self._total_deduplicated,
                "total_incidents":       self._total_incidents,
                "active_incidents":      len(self._active),
                "closed_incidents":      len(self._closed),
                "suppression_rate":      round(suppression_rate, 3),
                "dedup_window_seconds":  DEDUP_WINDOW,
            }

    def _close_incident(self, key):
        """Move incident from active to closed."""
        if key in self._active:
            inc = self._active.pop(key)
            closed = inc.to_dict()
            closed["status"] = "closed"
            closed["closed_at"] = datetime.now().isoformat()
            self._closed.append(closed)
            if inc.count > 1:
                print(f"[DEDUP] Incident closed — {inc.summary_line()}")


# ── Global singleton ───────────────────────────────────────
deduplicator = AlertDeduplicator()
