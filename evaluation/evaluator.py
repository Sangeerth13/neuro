"""
NeuroShield IDS — Evaluation Module
=====================================
Measures precision, recall, F1 score, false positive rate,
detection latency, and per-attack-type breakdown.

Usage:
    python evaluation/evaluator.py            # run full evaluation
    python evaluation/evaluator.py --quick    # quick test only
    python evaluation/evaluator.py --report   # save HTML report
"""

import sys
import os
import time
import json
import sqlite3
import threading
import argparse
from datetime import datetime

sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from database.db_config import get_connection, DB_PATH


# ─────────────────────────────────────────────────────────────
# ATTACK SCENARIOS
# Each scenario defines exactly what attack is injected and
# what alert the IDS is expected to produce.
# ─────────────────────────────────────────────────────────────

ATTACK_SCENARIOS = [
    # ── SNN attacks ──────────────────────────────────────────
    {
        "id":           "snn_freq_injection",
        "name":         "SNN Frequency Injection",
        "source":       "snn",
        "description":  "Spike rate floods to 200Hz (normal: 60Hz)",
        "signal": {
            "source":                "snn",
            "source_layer":          "snn",
            "spike_rate":            200.0,
            "inter_spike_interval":  5.0,
            "spike_amplitude":       1.0,
            "firing_pattern":        "burst",
        },
        "expected_attack": "frequency_injection",
        "expected_severity": "high",
    },
    {
        "id":           "snn_suppression",
        "name":         "SNN Suppression Attack",
        "source":       "snn",
        "description":  "Neurons silenced — spike rate drops to 0Hz",
        "signal": {
            "source":                "snn",
            "source_layer":          "snn",
            "spike_rate":            0.5,
            "inter_spike_interval":  2000.0,
            "spike_amplitude":       0.1,
            "firing_pattern":        "silent",
        },
        "expected_attack": "suppression_attack",
        "expected_severity": "high",
    },
    {
        "id":           "snn_timing_attack",
        "name":         "SNN Timing Gap Attack",
        "source":       "snn",
        "description":  "ISI stretched to 500ms (normal: ~16ms)",
        "signal": {
            "source":                "snn",
            "source_layer":          "snn",
            "spike_rate":            5.0,
            "inter_spike_interval":  500.0,
            "spike_amplitude":       1.0,
            "firing_pattern":        "sparse",
        },
        "expected_attack": "timing_attack",
        "expected_severity": "medium",
    },
    {
        "id":           "snn_mimicry",
        "name":         "SNN Mimicry / Slow Drift",
        "source":       "snn",
        "description":  "Gradual drift from 60Hz to 160Hz",
        "signal": {
            "source":                "snn",
            "source_layer":          "snn",
            "spike_rate":            160.0,
            "inter_spike_interval":  6.0,
            "spike_amplitude":       1.0,
            "firing_pattern":        "drift",
            "drift":                 True,
        },
        "expected_attack": "frequency_injection",
        "expected_severity": "high",
    },

    # ── IoT attacks ───────────────────────────────────────────
    {
        "id":           "iot_value_high",
        "name":         "IoT Value Injection (High)",
        "source":       "iot",
        "description":  "Temperature sensor injected with 999°C",
        "signal": {
            "source":           "iot",
            "source_layer":     "iot",
            "value":            999.0,
            "message_frequency": 1.0,
            "payload_size":     112,
            "anomaly":          True,
        },
        "expected_attack": "value_injection",
        "expected_severity": "high",
    },
    {
        "id":           "iot_value_low",
        "name":         "IoT Value Injection (Low)",
        "source":       "iot",
        "description":  "Temperature sensor injected with -99°C",
        "signal": {
            "source":           "iot",
            "source_layer":     "iot",
            "value":            -99.0,
            "message_frequency": 1.0,
            "payload_size":     112,
            "anomaly":          True,
        },
        "expected_attack": "value_injection",
        "expected_severity": "high",
    },
    {
        "id":           "iot_dos",
        "name":         "IoT DoS Flood",
        "source":       "iot",
        "description":  "30 MQTT messages per second (normal: ~0.3/s)",
        "signal": {
            "source":           "iot",
            "source_layer":     "iot",
            "value":            22.0,
            "message_frequency": 30.0,
            "payload_size":     112,
        },
        "expected_attack": "dos_attack",
        "expected_severity": "critical",
    },

    # ── Webcam attacks ────────────────────────────────────────
    {
        "id":           "webcam_intrusion",
        "name":         "Physical Intrusion",
        "source":       "webcam",
        "description":  "High motion score — object in camera frame",
        "signal": {
            "source":          "webcam",
            "source_layer":    "webcam",
            "motion_score":    85.0,
            "contour_count":   3,
            "motion_area":     5000.0,
            "intrusion_flag":  True,
        },
        "expected_attack": "physical_intrusion",
        "expected_severity": "high",
    },
]

# Normal (benign) signals — should NOT produce alerts
NORMAL_SCENARIOS = [
    {
        "id":   "normal_snn",
        "source": "snn",
        "signal": {
            "source":                "snn",
            "source_layer":          "snn",
            "spike_rate":            60.0,
            "inter_spike_interval":  16.6,
            "spike_amplitude":       1.0,
            "firing_pattern":        "normal",
        },
    },
    {
        "id":   "normal_iot",
        "source": "iot",
        "signal": {
            "source":           "iot",
            "source_layer":     "iot",
            "value":            22.5,
            "message_frequency": 0.3,
            "payload_size":     112,
        },
    },
    {
        "id":   "normal_webcam",
        "source": "webcam",
        "signal": {
            "source":          "webcam",
            "source_layer":    "webcam",
            "motion_score":    2.0,
            "contour_count":   0,
            "motion_area":     0.0,
            "intrusion_flag":  False,
        },
    },
]


# ─────────────────────────────────────────────────────────────
# DIRECT DETECTOR RUNNER
# Bypasses queue and calls detectors directly for instant results
# ─────────────────────────────────────────────────────────────

def run_detection_on_signal(signal):
    """
    Runs signal through all IDS layers and returns result dict.
    Does NOT require the full system to be running.
    """
    from ids.rule_based_detector import check_rules
    from ids.statistical_detector import check_statistical
    from ids.threat_classifier import classify_threat

    result = {
        "signal_id":    signal.get("source", "unknown"),
        "rule_flagged": False,
        "stat_flagged": False,
        "attack_type":  None,
        "severity":     None,
        "rule_name":    None,
        "z_score":      None,
        "confidence":   0.0,
        "layers_fired": [],
    }

    # Layer 1 — Rules
    rule_flagged, rule_attack, rule_sev, rule_name = check_rules(signal)
    if rule_flagged:
        result["rule_flagged"] = True
        result["attack_type"]  = rule_attack
        result["severity"]     = rule_sev
        result["rule_name"]    = rule_name
        result["layers_fired"].append("rule")

    # Layer 2 — Statistical
    try:
        stat_flagged, z_score, stat_sev = check_statistical(signal)
        result["z_score"] = round(z_score, 3) if z_score else None
        if stat_flagged:
            result["stat_flagged"] = True
            result["layers_fired"].append("statistical")
            if not result["attack_type"]:
                attack, sev = classify_threat(signal)
                result["attack_type"] = attack
                result["severity"]    = sev
    except Exception:
        pass

    # Combine — alert fires if any layer flagged
    result["detected"] = result["rule_flagged"] or result["stat_flagged"]

    if result["detected"] and not result["attack_type"]:
        result["attack_type"], result["severity"] = classify_threat(signal)

    return result


# ─────────────────────────────────────────────────────────────
# METRICS ENGINE
# ─────────────────────────────────────────────────────────────

class MetricsEngine:

    def __init__(self):
        self.results = []

    def run_attack_scenarios(self, warm_up=True):
        """Run all attack scenarios and collect results."""
        print("\n[EVAL] Running attack scenarios...")

        # Warm up statistical baseline with normal signals
        if warm_up:
            self._warm_up_baseline()

        for scenario in ATTACK_SCENARIOS:
            t_start = time.time()
            detection = run_detection_on_signal(scenario["signal"])
            latency_ms = (time.time() - t_start) * 1000

            expected = scenario["expected_attack"]
            detected_attack = detection.get("attack_type")
            was_detected = detection["detected"]

            # True positive — correctly detected AND correct attack type
            if was_detected and detected_attack == expected:
                outcome = "TP"
            # Detected but wrong attack type
            elif was_detected and detected_attack != expected:
                outcome = "TP_WRONG_TYPE"
            # Not detected — missed attack
            else:
                outcome = "FN"

            result = {
                "scenario_id":      scenario["id"],
                "scenario_name":    scenario["name"],
                "source":           scenario["source"],
                "expected_attack":  expected,
                "detected_attack":  detected_attack,
                "expected_severity":scenario["expected_severity"],
                "detected_severity":detection.get("severity"),
                "outcome":          outcome,
                "detected":         was_detected,
                "layers_fired":     detection["layers_fired"],
                "z_score":          detection.get("z_score"),
                "latency_ms":       round(latency_ms, 3),
                "type":             "attack",
            }
            self.results.append(result)

            icon = "✓" if outcome in ("TP","TP_WRONG_TYPE") else "✗"
            print(f"  [{icon}] {scenario['name']:<35} → {outcome:<15} "
                  f"({detected_attack or 'none'}) [{latency_ms:.2f}ms]")

    def run_normal_scenarios(self):
        """Run normal (benign) signals — should NOT be flagged."""
        print("\n[EVAL] Running normal (benign) scenarios...")

        for scenario in NORMAL_SCENARIOS:
            detection = run_detection_on_signal(scenario["signal"])
            was_detected = detection["detected"]

            # False positive — normal signal incorrectly flagged
            outcome = "FP" if was_detected else "TN"

            result = {
                "scenario_id":      scenario["id"],
                "scenario_name":    f"Normal {scenario['source'].upper()} signal",
                "source":           scenario["source"],
                "expected_attack":  None,
                "detected_attack":  detection.get("attack_type"),
                "outcome":          outcome,
                "detected":         was_detected,
                "layers_fired":     detection["layers_fired"],
                "z_score":          detection.get("z_score"),
                "latency_ms":       0,
                "type":             "normal",
            }
            self.results.append(result)

            icon = "✓" if outcome == "TN" else "✗"
            print(f"  [{icon}] {result['scenario_name']:<35} → {outcome}")

    def _warm_up_baseline(self, n=60):
        """Feed normal signals to build statistical baseline."""
        print(f"[EVAL] Warming up baseline with {n} normal samples...")
        try:
            from ids.statistical_detector import update_baseline
            import random
            for _ in range(n):
                update_baseline({"source":"snn",    "spike_rate":60+random.gauss(0,3), "inter_spike_interval":16.6+random.gauss(0,1), "spike_amplitude":1.0})
                update_baseline({"source":"iot",    "value":22+random.gauss(0,1),       "message_frequency":0.3+random.gauss(0,0.05),   "payload_size":112})
                update_baseline({"source":"webcam", "motion_score":2+random.gauss(0,1), "contour_count":0,                               "motion_area":0})
        except Exception as e:
            print(f"[EVAL] Baseline warm-up skipped: {e}")

    def compute_metrics(self):
        """Compute all evaluation metrics from collected results."""
        attack_results = [r for r in self.results if r["type"] == "attack"]
        normal_results = [r for r in self.results if r["type"] == "normal"]

        TP = sum(1 for r in attack_results if r["outcome"] in ("TP", "TP_WRONG_TYPE"))
        FN = sum(1 for r in attack_results if r["outcome"] == "FN")
        FP = sum(1 for r in normal_results if r["outcome"] == "FP")
        TN = sum(1 for r in normal_results if r["outcome"] == "TN")

        total_attacks = TP + FN
        total_normal  = FP + TN

        precision  = TP / (TP + FP) if (TP + FP) > 0 else 0.0
        recall     = TP / (TP + FN) if (TP + FN) > 0 else 0.0
        f1         = (2 * precision * recall / (precision + recall)
                      if (precision + recall) > 0 else 0.0)
        fpr        = FP / (FP + TN) if (FP + TN) > 0 else 0.0
        accuracy   = (TP + TN) / (TP + TN + FP + FN) if (TP+TN+FP+FN) > 0 else 0.0

        latencies  = [r["latency_ms"] for r in attack_results if r["latency_ms"] > 0]
        avg_lat    = sum(latencies) / len(latencies) if latencies else 0
        max_lat    = max(latencies) if latencies else 0

        # Per-source breakdown
        source_metrics = {}
        for src in ["snn", "iot", "webcam"]:
            src_atk = [r for r in attack_results if r["source"] == src]
            src_nrm = [r for r in normal_results  if r["source"] == src]
            src_tp  = sum(1 for r in src_atk if r["outcome"] in ("TP","TP_WRONG_TYPE"))
            src_fn  = sum(1 for r in src_atk if r["outcome"] == "FN")
            src_fp  = sum(1 for r in src_nrm if r["outcome"] == "FP")
            src_p   = src_tp / (src_tp + src_fp) if (src_tp + src_fp) > 0 else 0
            src_r   = src_tp / (src_tp + src_fn) if (src_tp + src_fn) > 0 else 0
            src_f1  = (2*src_p*src_r/(src_p+src_r)) if (src_p+src_r) > 0 else 0
            source_metrics[src] = {
                "TP": src_tp, "FN": src_fn, "FP": src_fp,
                "precision": src_p, "recall": src_r, "f1": src_f1,
            }

        # Per-attack-type breakdown
        attack_types = list({r["expected_attack"] for r in attack_results if r["expected_attack"]})
        type_metrics = {}
        for at in attack_types:
            at_results = [r for r in attack_results if r["expected_attack"] == at]
            at_tp = sum(1 for r in at_results if r["outcome"] in ("TP","TP_WRONG_TYPE"))
            at_fn = sum(1 for r in at_results if r["outcome"] == "FN")
            type_metrics[at] = {
                "total": len(at_results),
                "detected": at_tp,
                "missed": at_fn,
                "detection_rate": at_tp / len(at_results) if at_results else 0,
            }

        return {
            "timestamp":       datetime.now().isoformat(),
            "TP": TP, "FN": FN, "FP": FP, "TN": TN,
            "total_attacks":   total_attacks,
            "total_normal":    total_normal,
            "precision":       round(precision,  4),
            "recall":          round(recall,     4),
            "f1_score":        round(f1,         4),
            "false_positive_rate": round(fpr,    4),
            "accuracy":        round(accuracy,   4),
            "avg_latency_ms":  round(avg_lat,    3),
            "max_latency_ms":  round(max_lat,    3),
            "source_metrics":  source_metrics,
            "attack_type_metrics": type_metrics,
            "raw_results":     self.results,
        }


# ─────────────────────────────────────────────────────────────
# DATABASE PERSISTENCE
# ─────────────────────────────────────────────────────────────

def save_metrics_to_db(metrics):
    """Save evaluation run to database."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS evaluation_runs (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp       TEXT,
            tp              INTEGER,
            fn              INTEGER,
            fp              INTEGER,
            tn              INTEGER,
            precision       REAL,
            recall          REAL,
            f1_score        REAL,
            fpr             REAL,
            accuracy        REAL,
            avg_latency_ms  REAL,
            max_latency_ms  REAL,
            details_json    TEXT
        )
    """)
    conn.execute("""
        INSERT INTO evaluation_runs
        (timestamp,tp,fn,fp,tn,precision,recall,f1_score,fpr,accuracy,
         avg_latency_ms,max_latency_ms,details_json)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (
        metrics["timestamp"],
        metrics["TP"], metrics["FN"], metrics["FP"], metrics["TN"],
        metrics["precision"], metrics["recall"], metrics["f1_score"],
        metrics["false_positive_rate"], metrics["accuracy"],
        metrics["avg_latency_ms"], metrics["max_latency_ms"],
        json.dumps({
            "source_metrics":      metrics["source_metrics"],
            "attack_type_metrics": metrics["attack_type_metrics"],
        })
    ))
    conn.commit()
    conn.close()
    print("[EVAL] Metrics saved to database.")


def get_evaluation_history():
    """Retrieve all past evaluation runs."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("""
            SELECT * FROM evaluation_runs ORDER BY timestamp DESC LIMIT 20
        """).fetchall()
        return [dict(r) for r in rows]
    except Exception:
        return []
    finally:
        conn.close()


# ─────────────────────────────────────────────────────────────
# CONSOLE REPORT
# ─────────────────────────────────────────────────────────────

def print_report(metrics):
    W = 60
    SEP = "─" * W

    print(f"\n{'═'*W}")
    print(f"  NEUROSHIELD IDS — EVALUATION REPORT")
    print(f"  {metrics['timestamp']}")
    print(f"{'═'*W}")

    print(f"\n  CONFUSION MATRIX")
    print(f"  {SEP}")
    print(f"  {'':20} Predicted Attack   Predicted Normal")
    print(f"  {'Actual Attack':20} TP = {metrics['TP']:<14} FN = {metrics['FN']}")
    print(f"  {'Actual Normal':20} FP = {metrics['FP']:<14} TN = {metrics['TN']}")

    print(f"\n  CORE METRICS")
    print(f"  {SEP}")
    p  = metrics['precision']
    r  = metrics['recall']
    f1 = metrics['f1_score']
    fp = metrics['false_positive_rate']
    ac = metrics['accuracy']

    def bar(val, width=20):
        filled = int(val * width)
        return "█" * filled + "░" * (width - filled)

    def grade(val):
        if val >= 0.95: return "EXCELLENT"
        if val >= 0.85: return "GOOD"
        if val >= 0.70: return "ACCEPTABLE"
        return "NEEDS IMPROVEMENT"

    print(f"  Precision  : {p:.1%}  {bar(p)}  {grade(p)}")
    print(f"  Recall     : {r:.1%}  {bar(r)}  {grade(r)}")
    print(f"  F1 Score   : {f1:.1%}  {bar(f1)}  {grade(f1)}")
    print(f"  FP Rate    : {fp:.1%}  {bar(fp)}  {'LOW (GOOD)' if fp<0.1 else 'HIGH (BAD)'}")
    print(f"  Accuracy   : {ac:.1%}  {bar(ac)}  {grade(ac)}")

    print(f"\n  DETECTION LATENCY")
    print(f"  {SEP}")
    print(f"  Average    : {metrics['avg_latency_ms']:.3f} ms")
    print(f"  Maximum    : {metrics['max_latency_ms']:.3f} ms")

    print(f"\n  PER-SOURCE BREAKDOWN")
    print(f"  {SEP}")
    print(f"  {'Source':<12} {'Precision':>10} {'Recall':>10} {'F1':>10} {'TP':>5} {'FN':>5} {'FP':>5}")
    print(f"  {'─'*55}")
    for src, m in metrics["source_metrics"].items():
        print(f"  {src.upper():<12} "
              f"{m['precision']:>9.1%} "
              f"{m['recall']:>10.1%} "
              f"{m['f1']:>10.1%} "
              f"{m['TP']:>5} "
              f"{m['FN']:>5} "
              f"{m['FP']:>5}")

    print(f"\n  PER-ATTACK-TYPE DETECTION RATE")
    print(f"  {SEP}")
    for at, m in metrics["attack_type_metrics"].items():
        rate = m["detection_rate"]
        icon = "✓" if rate == 1.0 else ("~" if rate > 0 else "✗")
        print(f"  [{icon}] {at:<30} {rate:.0%}  ({m['detected']}/{m['total']} detected)")

    print(f"\n  DETAILED RESULTS")
    print(f"  {SEP}")
    for r in metrics["raw_results"]:
        if r["type"] == "attack":
            icon = "✓" if r["outcome"] in ("TP","TP_WRONG_TYPE") else "✗"
            layers = "+".join(r["layers_fired"]) if r["layers_fired"] else "none"
            print(f"  [{icon}] {r['scenario_name']:<35} "
                  f"{r['outcome']:<15} layers=[{layers}] "
                  f"{r['latency_ms']:.2f}ms")
        else:
            icon = "✓" if r["outcome"] == "TN" else "✗"
            print(f"  [{icon}] {r['scenario_name']:<35} {r['outcome']}")

    print(f"\n{'═'*W}\n")


# ─────────────────────────────────────────────────────────────
# HTML REPORT
# ─────────────────────────────────────────────────────────────

def save_html_report(metrics, path=None):
    if path is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(os.path.dirname(__file__), f"report_{ts}.html")

    rows_html = ""
    for r in metrics["raw_results"]:
        if r["type"] == "attack":
            ok = r["outcome"] in ("TP", "TP_WRONG_TYPE")
            color = "#00ff9d" if ok else "#ff3355"
            icon  = "✓" if ok else "✗"
            layers = "+".join(r["layers_fired"]) if r["layers_fired"] else "—"
            rows_html += f"""
            <tr>
              <td style='color:#4a8a6a'>{r['source'].upper()}</td>
              <td>{r['scenario_name']}</td>
              <td style='color:#aaa'>{r['expected_attack']}</td>
              <td style='color:{color}'>{r['detected_attack'] or '—'}</td>
              <td><span style='color:{color};font-weight:700'>{icon} {r['outcome']}</span></td>
              <td style='color:#ffaa00'>{layers}</td>
              <td style='color:#4a8a6a'>{r['latency_ms']:.3f} ms</td>
            </tr>"""
        else:
            ok = r["outcome"] == "TN"
            color = "#00ff9d" if ok else "#ff3355"
            rows_html += f"""
            <tr>
              <td style='color:#4a8a6a'>{r['source'].upper()}</td>
              <td>{r['scenario_name']}</td>
              <td style='color:#aaa'>—</td>
              <td style='color:#aaa'>—</td>
              <td><span style='color:{color};font-weight:700'>{r['outcome']}</span></td>
              <td>—</td><td>—</td>
            </tr>"""

    def meter(val, color="#00ff9d"):
        pct = int(val * 100)
        bad = val < 0.7
        c   = "#ff3355" if bad else color
        return f"""
          <div style='margin-bottom:14px'>
            <div style='display:flex;justify-content:space-between;margin-bottom:4px'>
              <span style='color:#4a8a6a;font-size:11px;letter-spacing:2px'></span>
              <span style='color:{c};font-family:Orbitron,monospace;font-size:14px'>{pct}%</span>
            </div>
            <div style='height:4px;background:#0d2e3a;border-radius:2px'>
              <div style='height:100%;width:{pct}%;background:{c};box-shadow:0 0 8px {c};border-radius:2px;transition:width .6s'></div>
            </div>
          </div>"""

    src_rows = ""
    for src, m in metrics["source_metrics"].items():
        src_rows += f"""
        <tr>
          <td style='color:#00aaff'>{src.upper()}</td>
          <td style='color:#00ff9d'>{m['precision']:.1%}</td>
          <td style='color:#ffaa00'>{m['recall']:.1%}</td>
          <td style='color:#00ff9d'>{m['f1']:.1%}</td>
          <td style='color:#4a8a6a'>{m['TP']}</td>
          <td style='color:#ff3355'>{m['FN']}</td>
          <td style='color:#ff7700'>{m['FP']}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>NeuroShield Evaluation Report</title>
<link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@700;900&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
*{{margin:0;padding:0;box-sizing:border-box;}}
body{{background:#020508;color:#c8e8d8;font-family:'IBM Plex Mono',monospace;padding:32px;}}
body::before{{content:'';position:fixed;inset:0;background:radial-gradient(ellipse 80% 50% at 20% 40%,rgba(0,255,157,0.03),transparent 60%);pointer-events:none;}}
h1{{font-family:Orbitron,monospace;font-size:22px;color:#00ff9d;letter-spacing:4px;text-shadow:0 0 20px rgba(0,255,157,.4);margin-bottom:4px;}}
.sub{{color:#4a8a6a;font-size:11px;letter-spacing:3px;margin-bottom:32px;}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:28px;}}
.card{{background:#071318;border:1px solid #0d2e3a;border-radius:3px;padding:18px;position:relative;overflow:hidden;}}
.card::before{{content:'';position:absolute;top:0;left:0;right:0;height:2px;}}
.card.green::before{{background:#00ff9d;box-shadow:0 0 10px #00ff9d;}}
.card.amber::before{{background:#ffaa00;box-shadow:0 0 10px #ffaa00;}}
.card.red::before{{background:#ff3355;box-shadow:0 0 10px #ff3355;}}
.card.blue::before{{background:#00aaff;box-shadow:0 0 10px #00aaff;}}
.clbl{{font-family:Orbitron,monospace;font-size:8px;letter-spacing:3px;color:#4a8a6a;margin-bottom:8px;}}
.cval{{font-family:Orbitron,monospace;font-size:36px;font-weight:900;line-height:1;}}
.card.green .cval{{color:#00ff9d;text-shadow:0 0 20px rgba(0,255,157,.4);}}
.card.amber .cval{{color:#ffaa00;text-shadow:0 0 20px rgba(255,170,0,.4);}}
.card.red   .cval{{color:#ff3355;text-shadow:0 0 20px rgba(255,51,85,.4);}}
.card.blue  .cval{{color:#00aaff;text-shadow:0 0 20px rgba(0,170,255,.4);}}
.panel{{background:#071318;border:1px solid #0d2e3a;border-radius:3px;padding:20px;margin-bottom:20px;}}
.panel::before{{content:'';display:block;height:1px;background:linear-gradient(90deg,transparent,rgba(0,255,157,.25),transparent);margin-bottom:16px;}}
.ptit{{font-family:Orbitron,monospace;font-size:9px;letter-spacing:3px;color:#4a8a6a;margin-bottom:14px;text-transform:uppercase;}}
table{{width:100%;border-collapse:collapse;font-size:11px;}}
th{{text-align:left;padding:7px 10px;font-family:Orbitron,monospace;font-size:8px;letter-spacing:2px;color:#1a4030;border-bottom:1px solid #0d2e3a;}}
td{{padding:8px 10px;border-bottom:1px solid rgba(13,46,58,.4);color:#4a8a6a;}}
tr:hover td{{background:#0a1c24;}}
.conf-matrix{{display:grid;grid-template-columns:1fr 1fr;gap:12px;max-width:380px;}}
.cm-cell{{background:#0a1c24;border:1px solid #0d2e3a;border-radius:3px;padding:16px;text-align:center;}}
.cm-val{{font-family:Orbitron,monospace;font-size:28px;font-weight:900;}}
.cm-lbl{{font-size:9px;letter-spacing:2px;color:#4a8a6a;margin-top:4px;}}
</style>
</head>
<body>
<h1>NEUROSHIELD IDS</h1>
<div class="sub">EVALUATION REPORT · {metrics['timestamp']}</div>

<div class="grid">
  <div class="card green"><div class="clbl">PRECISION</div><div class="cval">{metrics['precision']:.0%}</div></div>
  <div class="card amber"><div class="clbl">RECALL</div><div class="cval">{metrics['recall']:.0%}</div></div>
  <div class="card green"><div class="clbl">F1 SCORE</div><div class="cval">{metrics['f1_score']:.0%}</div></div>
  <div class="card {'red' if metrics['false_positive_rate']>0.1 else 'blue'}"><div class="clbl">FP RATE</div><div class="cval">{metrics['false_positive_rate']:.0%}</div></div>
</div>

<div style="display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-bottom:20px">
  <div class="panel">
    <div class="ptit">CONFUSION MATRIX</div>
    <div class="conf-matrix">
      <div class="cm-cell"><div class="cm-val" style="color:#00ff9d">{metrics['TP']}</div><div class="cm-lbl">TRUE POSITIVE</div></div>
      <div class="cm-cell"><div class="cm-val" style="color:#ff3355">{metrics['FN']}</div><div class="cm-lbl">FALSE NEGATIVE</div></div>
      <div class="cm-cell"><div class="cm-val" style="color:#ff7700">{metrics['FP']}</div><div class="cm-lbl">FALSE POSITIVE</div></div>
      <div class="cm-cell"><div class="cm-val" style="color:#00aaff">{metrics['TN']}</div><div class="cm-lbl">TRUE NEGATIVE</div></div>
    </div>
    <div style="margin-top:16px">
      <div style="font-size:10px;color:#4a8a6a;margin-bottom:6px">OVERALL ACCURACY</div>
      {meter(metrics['accuracy'])}
      <div style="font-size:10px;color:#4a8a6a;margin-bottom:6px">PRECISION</div>
      {meter(metrics['precision'])}
      <div style="font-size:10px;color:#4a8a6a;margin-bottom:6px">RECALL</div>
      {meter(metrics['recall'], '#ffaa00')}
    </div>
  </div>
  <div class="panel">
    <div class="ptit">PER-SOURCE METRICS</div>
    <table>
      <thead><tr><th>SOURCE</th><th>PRECISION</th><th>RECALL</th><th>F1</th><th>TP</th><th>FN</th><th>FP</th></tr></thead>
      <tbody>{src_rows}</tbody>
    </table>
    <div style="margin-top:16px">
      <div class="ptit">DETECTION LATENCY</div>
      <div style="display:flex;gap:24px">
        <div><div style="font-size:9px;color:#4a8a6a;letter-spacing:2px;margin-bottom:4px">AVERAGE</div>
          <div style="font-family:Orbitron,monospace;font-size:18px;color:#00ff9d">{metrics['avg_latency_ms']:.3f}<span style="font-size:10px;color:#4a8a6a"> ms</span></div></div>
        <div><div style="font-size:9px;color:#4a8a6a;letter-spacing:2px;margin-bottom:4px">MAXIMUM</div>
          <div style="font-family:Orbitron,monospace;font-size:18px;color:#ffaa00">{metrics['max_latency_ms']:.3f}<span style="font-size:10px;color:#4a8a6a"> ms</span></div></div>
      </div>
    </div>
  </div>
</div>

<div class="panel">
  <div class="ptit">DETAILED TEST RESULTS</div>
  <table>
    <thead><tr><th>SOURCE</th><th>SCENARIO</th><th>EXPECTED</th><th>DETECTED</th><th>OUTCOME</th><th>LAYERS</th><th>LATENCY</th></tr></thead>
    <tbody>{rows_html}</tbody>
  </table>
</div>
</body>
</html>"""

    with open(path, "w") as f:
        f.write(html)
    print(f"[EVAL] HTML report saved → {path}")
    return path


# ─────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="NeuroShield IDS Evaluator")
    parser.add_argument("--quick",  action="store_true", help="Skip warm-up, run fast")
    parser.add_argument("--report", action="store_true", help="Save HTML report")
    parser.add_argument("--no-save",action="store_true", help="Don't save to database")
    args = parser.parse_args()

    print("\n" + "═"*60)
    print("  NEUROSHIELD IDS — EVALUATION SYSTEM")
    print("  Testing precision, recall, F1, FPR, latency")
    print("═"*60)

    engine = MetricsEngine()
    engine.run_attack_scenarios(warm_up=not args.quick)
    engine.run_normal_scenarios()

    metrics = engine.compute_metrics()
    print_report(metrics)

    if not args.no_save:
        save_metrics_to_db(metrics)

    if args.report:
        save_html_report(metrics)

    return metrics


if __name__ == "__main__":
    main()
