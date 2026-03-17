# Hardcoded threshold rules — first layer of detection
# Catches obvious attacks instantly with zero ML overhead

RULES = {
    "snn": {
        "high_spike_rate":  {"field": "spike_rate",           "threshold": 150,  "attack": "frequency_injection", "severity": "high"},
        "spike_silence":    {"field": "spike_rate",           "threshold": 2,    "attack": "suppression_attack",  "severity": "high",     "below": True},
        "timing_anomaly":   {"field": "inter_spike_interval", "threshold": 400,  "attack": "timing_attack",       "severity": "medium"},
    },
    "webcam": {
        "physical_intrusion": {"field": "motion_score",       "threshold": 75,   "attack": "physical_intrusion",  "severity": "high"},
        "motion_detected":    {"field": "motion_score",       "threshold": 20,   "attack": "motion_anomaly",      "severity": "low"},
    },
    "iot": {
        "dos_attack":       {"field": "message_frequency",    "threshold": 10,   "attack": "dos_attack",          "severity": "critical"},
        "value_injection":  {"field": "value",                "threshold": 100,  "attack": "value_injection",     "severity": "high"},
        "value_below":      {"field": "value",                "threshold": -10,  "attack": "value_injection",     "severity": "high",     "below": True},
    },
    "network": {
        "packet_flood":     {"field": "packets_recv_rate",    "threshold": 5000, "attack": "network_flood",       "severity": "critical"},
        "bandwidth_flood":  {"field": "bytes_recv_rate",      "threshold": 2_000_000, "attack": "network_flood",  "severity": "high"},
        "exfiltration":     {"field": "bytes_sent_rate",      "threshold": 500_000,   "attack": "data_exfiltration","severity": "high"},
        "drop_storm":       {"field": "dropin_rate",          "threshold": 200,  "attack": "packet_drop_storm",   "severity": "medium"},
    }
}


def check_rules(signal):
    """
    Applies hardcoded threshold rules to incoming signal.
    Returns: flagged (bool), attack_type (str), severity (str), rule_triggered (str)
    """
    source = signal.get("source", "")
    rules  = RULES.get(source, {})

    # Network signals may already have attack_type set by NetworkMonitor
    if source == "network" and signal.get("attack_type"):
        return True, signal["attack_type"], signal.get("severity", "medium"), "network_monitor"

    for rule_name, rule in rules.items():
        field = rule["field"]
        value = signal.get(field)

        if value is None:
            continue

        threshold = rule["threshold"]
        below     = rule.get("below", False)
        triggered = (value < threshold) if below else (value > threshold)

        if triggered:
            return True, rule["attack"], rule["severity"], rule_name

    # Direct flag checks
    if source == "webcam" and signal.get("intrusion_flag"):
        return True, "physical_intrusion", "high", "intrusion_zone_breach"

    if source == "iot" and signal.get("anomaly"):
        return True, "value_injection", "medium", "sensor_anomaly_flag"

    return False, None, None, None
