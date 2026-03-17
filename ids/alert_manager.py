import uuid
from datetime import datetime
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
from dashboard.log_manager import write_threat_log
from ids.alert_deduplicator import deduplicator


def create_alert(signal, attack_type, severity,
                 anomaly_score, confidence, model_used):
    """
    Creates and logs a confirmed threat alert.
    Deduplicates repeated alerts into incidents.
    Returns alert dict, or None if suppressed as duplicate.
    """
    alert_id  = str(uuid.uuid4())[:8].upper()
    timestamp = datetime.now().isoformat()
    source    = signal.get("source", "unknown")

    # ── Build per-source affected_node and detail string ──────────────
    if source == "snn":
        spikes = int(signal.get("spike_rate", 0) * 0.01 * 500) if signal.get("spike_rate") else 0
        rate   = signal.get("spike_rate", 0.0)
        n_id   = signal.get("neuron_id", "—")
        affected_node = f"neuron_{n_id}"
        detail        = f"Rate: {rate:.1f} Hz | Pattern: {signal.get('firing_pattern','—')}"
    elif source == "webcam":
        frame   = signal.get("frame_number", "—")
        score   = signal.get("motion_score", 0.0)
        conts   = signal.get("contour_count", 0)
        affected_node = f"frame_{frame}"
        detail        = f"Frame: {frame} | Score: {score:.2f} | Contours: {conts}"
    elif source == "iot":
        dev     = signal.get("device_id", "unknown")
        val     = signal.get("value", "—")
        freq    = signal.get("message_frequency", 0.0)
        affected_node = dev
        detail        = f"Device: {dev} | Value: {val} | Freq: {freq:.1f}/s"
    elif source in ("network", "net_monitor"):
        b_in    = signal.get("bytes_recv_rate", 0)
        b_out   = signal.get("bytes_sent_rate", 0)
        pkt_in  = signal.get("packets_recv_rate", 0)
        pkt_out = signal.get("packets_sent_rate", 0)
        affected_node = signal.get("interface", "en0")
        detail        = f"↓{b_in/1024:.1f}KB/s ↑{b_out/1024:.1f}KB/s | pkt_in={pkt_in}/s pkt_out={pkt_out}/s"
    else:
        affected_node = signal.get("neuron_id") or signal.get("device_id") or signal.get("frame_number") or "unknown"
        detail        = ""

    alert = {
        "alert_id":     alert_id,
        "timestamp":    timestamp,
        "source_layer": source,
        "attack_type":  attack_type,
        "severity":     severity,
        "anomaly_score":anomaly_score,
        "confidence":   confidence,
        "model_used":   model_used,
        "affected_node":str(affected_node),
        "response_taken": detail
    }

    # ── Deduplication ──────────────────────────────────────
    is_new, incident = deduplicator.process(alert)

    if not is_new:
        # Duplicate — update DB count but don't create new row
        _update_incident_count(incident)
        return None   # caller should treat None as "suppressed"

    # ── New incident — write to database ───────────────────
    write_threat_log(
        alert_id=alert_id,
        source_layer=source,
        attack_type=attack_type,
        severity=severity,
        anomaly_score=anomaly_score,
        confidence=confidence,
        model_used=model_used,
        affected_node=str(affected_node),
        duration_ms=0,
        response_taken=detail
    )

    severity_icon = {
        "critical": "🔴",
        "high":     "🟠",
        "medium":   "🟡",
        "low":      "🟢"
    }.get(severity, "⚪")

    print(f"[ALERT] {severity_icon} {severity.upper()} | "
          f"ID={alert_id} | {attack_type} | "
          f"source={source} | confidence={confidence:.2f}")

    return alert



def get_dedup_stats():
    """Return current deduplication statistics."""
    return deduplicator.get_stats()


def get_active_incidents():
    """Return all active (ongoing) incidents."""
    return deduplicator.get_active_incidents()


def get_closed_incidents(limit=50):
    """Return recently closed incidents."""
    return deduplicator.get_closed_incidents(limit)


def _update_incident_count(incident):
    """
    Update the original alert row's analyst_notes with current count.
    Keeps DB clean — one row per incident, count tracked in notes.
    """
    try:
        import sqlite3
        import sys, os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
        from database.db_config import DB_PATH
        conn = sqlite3.connect(DB_PATH)
        conn.execute("""
            UPDATE threat_logs
            SET analyst_notes = ?
            WHERE alert_id = ?
        """, (
            f"deduplicated: {incident.count} occurrences, "
            f"last seen {incident.last_seen[11:19]}",
            incident.first_alert_id
        ))
        conn.commit()
        conn.close()
    except Exception:
        pass
