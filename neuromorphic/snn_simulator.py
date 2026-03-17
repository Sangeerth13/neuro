import threading
import time
import json
import numpy as np
import logging
import sys
import os

logging.getLogger("brian2").setLevel(logging.ERROR)
from brian2 import prefs
prefs.codegen.target = 'numpy'

sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

SIGNAL_FILE = "/tmp/neuroshield_attack.json"


def read_attack_signal():
    """Reads current attack mode from keyboard controller signal file."""
    try:
        if os.path.exists(SIGNAL_FILE):
            with open(SIGNAL_FILE, "r") as f:
                data = json.load(f)
            # Signal expires after 10 seconds
            if time.time() - data.get("timestamp", 0) < 10:
                return data.get("attack_mode"), data.get("params", {})
    except Exception:
        pass
    return None, {}


class SNNSimulator:
    def __init__(self, ids_queue=None, n_neurons=10):
        self.ids_queue = ids_queue
        self.n_neurons = n_neurons
        self.stop_event = threading.Event()
        self.thread = threading.Thread(
            target=self._simulation_loop, daemon=True)

    def start(self):
        self.thread.start()
        print("[SNN] Simulator started.")

    def stop(self):
        self.stop_event.set()
        self.thread.join(timeout=5)
        print("[SNN] Simulator stopped.")

    def _simulation_loop(self):
        from neuromorphic.spike_encoder import encode_spikes
        window_ms = 500
        print("[SNN] Network running. Simulating spike activity...")

        while not self.stop_event.is_set():
            try:
                attack_mode, attack_params = read_attack_signal()

                if attack_mode == 'high_frequency':
                    input_rate = attack_params.get('rate', 200)
                elif attack_mode == 'silence':
                    input_rate = 1
                elif attack_mode == 'slow_drift':
                    # Ramp up over time
                    input_rate = attack_params.get('drift_rate', 60)
                    # Increase drift_rate in file each cycle
                    try:
                        if os.path.exists(SIGNAL_FILE):
                            with open(SIGNAL_FILE, "r") as f:
                                d = json.load(f)
                            current = d.get("params", {}).get(
                                "drift_rate", 60)
                            new_rate = min(150, current + 3)
                            d["params"]["drift_rate"] = new_rate
                            with open(SIGNAL_FILE, "w") as f:
                                json.dump(d, f)
                            input_rate = new_rate
                    except Exception:
                        pass
                elif attack_mode == 'timing_gap':
                    input_rate = attack_params.get('rate', 5)
                else:
                    input_rate = 60  # normal baseline

                spike_data = self._generate_spikes(input_rate, window_ms)

                encode_spikes(
                    spike_times=spike_data['times'],
                    spike_neurons=spike_data['neurons'],
                    n_neurons=self.n_neurons,
                    window_ms=window_ms,
                    attack_mode=attack_mode,
                    ids_queue=self.ids_queue
                )

            except Exception as e:
                print(f"[SNN ERROR] {e}")

            time.sleep(0.5)

    def _generate_spikes(self, input_rate_hz, window_ms):
        spike_times = []
        spike_neurons = []
        for neuron_id in range(self.n_neurons):
            expected = (input_rate_hz * window_ms) / 1000.0
            rate = np.random.normal(expected, expected * 0.2)
            n_spikes = max(0, int(np.random.poisson(max(0, rate))))
            if n_spikes > 0:
                times = np.sort(
                    np.random.uniform(0, window_ms, n_spikes))
                spike_times.extend(times.tolist())
                spike_neurons.extend([neuron_id] * n_spikes)
        return {
            'times': np.array(spike_times),
            'neurons': np.array(spike_neurons)
        }


if __name__ == "__main__":
    print("[SNN] Running standalone test — press Ctrl+C to stop.")
    simulator = SNNSimulator(ids_queue=None)
    simulator.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[SNN] Stopping...")
        simulator.stop()
