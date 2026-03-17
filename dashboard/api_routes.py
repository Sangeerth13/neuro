from flask import Blueprint, jsonify, request, Response, session
import csv
import io
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
from dashboard.log_manager import (
    get_recent_threats, get_recent_spikes,
    get_recent_webcam, get_recent_iot,
    get_health_snapshot, get_attack_summary,
    acknowledge_alert
)
from dashboard.rbac import login_required

api = Blueprint('api', __name__)


@api.route('/api/alerts')
@login_required
def get_alerts():
    return jsonify(get_recent_threats(50))


@api.route('/api/spikes')
@login_required
def get_spikes():
    return jsonify(get_recent_spikes(100))


@api.route('/api/webcam')
@login_required
def get_webcam():
    return jsonify(get_recent_webcam(50))


@api.route('/api/iot')
@login_required
def get_iot():
    return jsonify(get_recent_iot(50))


@api.route('/api/health')
@login_required
def get_health():
    return jsonify(get_health_snapshot())


@api.route('/api/stats')
@login_required
def get_stats():
    threats  = get_recent_threats(1000)
    summary  = get_attack_summary()
    return jsonify({
        "total_alerts":   len(threats),
        "attack_summary": summary,
        "critical": sum(1 for t in threats if t.get("severity") == "critical"),
        "high":     sum(1 for t in threats if t.get("severity") == "high"),
        "medium":   sum(1 for t in threats if t.get("severity") == "medium"),
        "low":      sum(1 for t in threats if t.get("severity") == "low"),
    })


@api.route('/api/acknowledge', methods=['POST'])
@login_required
def acknowledge():
    role = session.get('role', '')
    if role == 'viewer':
        return jsonify({"status": "error", "reason": "insufficient permissions"}), 403
    data = request.get_json()
    alert_id = data.get('alert_id') if data else None
    if alert_id and acknowledge_alert(alert_id):
        return jsonify({"status": "ok"})
    return jsonify({"status": "error"}), 400


@api.route('/api/export/csv')
@login_required
def export_csv():
    role = session.get('role', '')
    if role == 'viewer':
        return jsonify({"status": "error", "reason": "insufficient permissions"}), 403
    threats = get_recent_threats(1000)
    output  = io.StringIO()
    if threats:
        writer = csv.DictWriter(output, fieldnames=threats[0].keys())
        writer.writeheader()
        writer.writerows(threats)
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={"Content-Disposition":
                 "attachment; filename=neuroshield_threats.csv"}
    )


@api.route('/api/sensor', methods=['POST'])
def receive_sensor():
    data = request.get_json()
    if data:
        from dashboard.app import iot_listener
        if iot_listener:
            iot_listener.handle_http_sensor(data)
    return jsonify({"status": "received"})


@api.route('/api/incidents')
@login_required
def get_incidents():
    """Return active and recently closed incidents."""
    from ids.alert_manager import get_active_incidents, get_closed_incidents
    return jsonify({
        "active":  get_active_incidents(),
        "closed":  get_closed_incidents(20),
    })


@api.route('/api/dedup-stats')
@login_required
def get_dedup_stats():
    """Return deduplication statistics."""
    from ids.alert_manager import get_dedup_stats
    return jsonify(get_dedup_stats())
