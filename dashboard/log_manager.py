import sqlite3
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
from database.db_config import get_connection


# ─────────────────────────────────────────
# WRITE FUNCTIONS
# ─────────────────────────────────────────

def write_spike_log(neuron_id, spike_rate, inter_spike_interval,
                    spike_amplitude, firing_pattern, network_layer):
    try:
        conn = get_connection()
        conn.execute("""
            INSERT INTO spike_logs
            (neuron_id, spike_rate, inter_spike_interval,
             spike_amplitude, firing_pattern, network_layer)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (neuron_id, spike_rate, inter_spike_interval,
              spike_amplitude, firing_pattern, network_layer))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[LOG ERROR] spike_logs: {e}")


def write_anomaly_log(source_layer, observed_value, baseline_value,
                      z_score, iqr_breach, severity, passed_to_ml):
    try:
        conn = get_connection()
        conn.execute("""
            INSERT INTO anomaly_logs
            (source_layer, observed_value, baseline_value,
             z_score, iqr_breach, severity, passed_to_ml)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (source_layer, observed_value, baseline_value,
              z_score, int(iqr_breach), severity, int(passed_to_ml)))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[LOG ERROR] anomaly_logs: {e}")


def write_threat_log(alert_id, source_layer, attack_type, severity,
                     anomaly_score, confidence, model_used,
                     affected_node, duration_ms, response_taken):
    try:
        conn = get_connection()
        conn.execute("""
            INSERT INTO threat_logs
            (alert_id, source_layer, attack_type, severity,
             anomaly_score, confidence, model_used, affected_node,
             duration_ms, response_taken)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (alert_id, source_layer, attack_type, severity,
              anomaly_score, confidence, model_used, affected_node,
              duration_ms, response_taken))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[LOG ERROR] threat_logs: {e}")


def write_webcam_log(frame_number, motion_score, intrusion_flag,
                     snapshot_path, contour_count, motion_area):
    try:
        conn = get_connection()
        conn.execute("""
            INSERT INTO webcam_logs
            (frame_number, motion_score, intrusion_flag,
             snapshot_path, contour_count, motion_area)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (frame_number, motion_score, int(intrusion_flag),
              snapshot_path, contour_count, motion_area))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[LOG ERROR] webcam_logs: {e}")


def write_iot_log(device_id, protocol, mqtt_topic, payload,
                  payload_size, message_frequency, anomaly_flag,
                  attack_type, connection_status):
    try:
        conn = get_connection()
        conn.execute("""
            INSERT INTO iot_logs
            (device_id, protocol, mqtt_topic, payload, payload_size,
             message_frequency, anomaly_flag, attack_type, connection_status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (device_id, protocol, mqtt_topic, payload, payload_size,
              message_frequency, int(anomaly_flag), attack_type,
              connection_status))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[LOG ERROR] iot_logs: {e}")


def write_health_log(cpu_usage, memory_usage, inference_time_ms,
                     false_positive_count, ids_uptime_seconds,
                     baseline_last_updated, error_message=None):
    try:
        conn = get_connection()
        conn.execute("""
            INSERT INTO system_health_logs
            (cpu_usage, memory_usage, inference_time_ms,
             false_positive_count, ids_uptime_seconds,
             baseline_last_updated, error_message)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (cpu_usage, memory_usage, inference_time_ms,
              false_positive_count, ids_uptime_seconds,
              baseline_last_updated, error_message))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[LOG ERROR] system_health_logs: {e}")


# ─────────────────────────────────────────
# READ FUNCTIONS (for dashboard)
# ─────────────────────────────────────────

def get_recent_threats(limit=50):
    try:
        conn = get_connection()
        rows = conn.execute("""
            SELECT * FROM threat_logs
            ORDER BY timestamp DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        print(f"[READ ERROR] threat_logs: {e}")
        return []


def get_recent_spikes(limit=100):
    try:
        conn = get_connection()
        rows = conn.execute("""
            SELECT * FROM spike_logs
            ORDER BY timestamp DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        print(f"[READ ERROR] spike_logs: {e}")
        return []


def get_recent_webcam(limit=50):
    try:
        conn = get_connection()
        rows = conn.execute("""
            SELECT * FROM webcam_logs
            ORDER BY timestamp DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        print(f"[READ ERROR] webcam_logs: {e}")
        return []


def get_recent_iot(limit=50):
    try:
        conn = get_connection()
        rows = conn.execute("""
            SELECT * FROM iot_logs
            ORDER BY timestamp DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        print(f"[READ ERROR] iot_logs: {e}")
        return []


def get_health_snapshot():
    try:
        conn = get_connection()
        row = conn.execute("""
            SELECT * FROM system_health_logs
            ORDER BY timestamp DESC LIMIT 1
        """).fetchone()
        conn.close()
        return dict(row) if row else {}
    except Exception as e:
        print(f"[READ ERROR] system_health_logs: {e}")
        return {}


def get_attack_summary():
    try:
        conn = get_connection()
        rows = conn.execute("""
            SELECT attack_type, COUNT(*) as count
            FROM threat_logs
            GROUP BY attack_type
            ORDER BY count DESC
        """).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        print(f"[READ ERROR] attack_summary: {e}")
        return []


def acknowledge_alert(alert_id):
    try:
        conn = get_connection()
        conn.execute("""
            UPDATE threat_logs
            SET analyst_notes = 'acknowledged'
            WHERE alert_id = ?
        """, (alert_id,))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"[UPDATE ERROR] acknowledge: {e}")
        return False
