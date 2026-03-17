# Maps detected anomaly patterns to specific attack type labels

CLASSIFICATION_RULES = [
    # SNN attacks
    {"source": "snn", "spike_rate_min": 150,                          "attack": "frequency_injection", "severity": "high"},
    {"source": "snn", "spike_rate_max": 2,                            "attack": "suppression_attack",  "severity": "high"},
    {"source": "snn", "isi_min": 400,                                 "attack": "timing_attack",       "severity": "medium"},
    {"source": "snn", "firing_pattern": "burst",                      "attack": "frequency_injection", "severity": "high"},
    {"source": "snn", "firing_pattern": "silent",                     "attack": "suppression_attack",  "severity": "high"},
    {"source": "snn", "drift": True,                                  "attack": "mimicry_attack",      "severity": "medium"},

    # Webcam attacks
    {"source": "webcam", "intrusion_flag": True,                      "attack": "physical_intrusion",  "severity": "high"},
    {"source": "webcam", "motion_score_min": 75,                      "attack": "physical_intrusion",  "severity": "high"},
    {"source": "webcam", "motion_score_min": 20,                      "attack": "motion_anomaly",      "severity": "low"},

    # IoT attacks
    {"source": "iot", "message_frequency_min": 50,                    "attack": "dos_attack",          "severity": "critical"},
    {"source": "iot", "value_min": 100,                               "attack": "value_injection",     "severity": "high"},
    {"source": "iot", "value_max": -10,                               "attack": "value_injection",     "severity": "high"},
    {"source": "iot", "anomaly": True,                                "attack": "value_injection",     "severity": "medium"},
]


def classify_threat(signal, rule_attack=None, rule_severity=None):
    """
    Maps signal to attack type and severity.
    Returns: attack_type (str), severity (str)
    """
    source = signal.get("source", "unknown")

    # Use rule-based result if already classified
    if rule_attack:
        return rule_attack, rule_severity or "medium"

    # Try to classify from signal fields
    for rule in CLASSIFICATION_RULES:
        if rule.get("source") != source:
            continue

        matched = True

        if "spike_rate_min" in rule:
            if signal.get("spike_rate", 0) < rule["spike_rate_min"]:
                matched = False
        if "spike_rate_max" in rule:
            if signal.get("spike_rate", 999) > rule["spike_rate_max"]:
                matched = False
        if "isi_min" in rule:
            if signal.get("inter_spike_interval", 0) < rule["isi_min"]:
                matched = False
        if "firing_pattern" in rule:
            if signal.get("firing_pattern") != rule["firing_pattern"]:
                matched = False
        if "intrusion_flag" in rule:
            if not signal.get("intrusion_flag"):
                matched = False
        if "motion_score_min" in rule:
            if signal.get("motion_score", 0) < rule["motion_score_min"]:
                matched = False
        if "message_frequency_min" in rule:
            if signal.get("message_frequency", 0) < rule["message_frequency_min"]:
                matched = False
        if "value_min" in rule:
            if signal.get("value", 0) < rule["value_min"]:
                matched = False
        if "value_max" in rule:
            if signal.get("value", 0) > rule["value_max"]:
                matched = False
        if "anomaly" in rule:
            if not signal.get("anomaly"):
                matched = False

        if matched:
            return rule["attack"], rule["severity"]

    return "unknown_anomaly", "low"
