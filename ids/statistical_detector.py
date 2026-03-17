import numpy as np
from collections import defaultdict, deque


# Rolling baseline per source per field
_baselines = defaultdict(lambda: deque(maxlen=500))

# Fields to track per source
TRACKED_FIELDS = {
    "snn":    ["spike_rate", "inter_spike_interval"],
    "webcam": ["motion_score", "motion_area"],
    "iot":    ["value", "message_frequency"]
}


def update_baseline(source, signal):
    """Adds normal reading to rolling baseline."""
    fields = TRACKED_FIELDS.get(source, [])
    for field in fields:
        val = signal.get(field)
        if val is not None:
            key = f"{source}_{field}"
            _baselines[key].append(float(val))


def check_statistical(signal):
    """
    Runs z-score and IQR checks on signal values.
    Returns: flagged (bool), z_score (float),
             iqr_breach (bool), severity (str), baseline_value (float)
    """
    source = signal.get("source", "")
    fields = TRACKED_FIELDS.get(source, [])

    max_z = 0.0
    iqr_breach = False
    flagged_value = None
    baseline_val = 0.0

    for field in fields:
        val = signal.get(field)
        if val is None:
            continue

        key = f"{source}_{field}"
        baseline = list(_baselines[key])

        if len(baseline) < 30:
            # Not enough data yet — skip statistical check
            continue

        arr = np.array(baseline)
        mean = np.mean(arr)
        std = np.std(arr)
        baseline_val = round(float(mean), 4)

        # Z-score check
        if std > 0:
            z = abs((float(val) - mean) / std)
        else:
            z = 0.0

        if z > max_z:
            max_z = z
            flagged_value = val

        # IQR check
        q1 = np.percentile(arr, 25)
        q3 = np.percentile(arr, 75)
        iqr = q3 - q1
        lower = q1 - 1.5 * iqr
        upper = q3 + 1.5 * iqr

        if float(val) < lower or float(val) > upper:
            iqr_breach = True

    # Determine severity from z-score
    if max_z > 5.0:
        severity = "high"
    elif max_z > 3.5:
        severity = "medium"
    elif max_z > 2.0:
        severity = "low"
    else:
        severity = None

    flagged = severity is not None or iqr_breach

    return (flagged, round(max_z, 4), iqr_breach,
            severity or "low", baseline_val)
