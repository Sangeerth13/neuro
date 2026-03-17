import numpy as np
from datetime import datetime
import time
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
from dashboard.log_manager import write_spike_log

# Throttle SNN console output — only print on status change or every 10s
_last_print_time = 0.0
_last_status = None


def encode_spikes(spike_times, spike_neurons, n_neurons,
                  window_ms, attack_mode, ids_queue=None):
    """
    Encodes spike monitor output into per-neuron signal dictionaries.
    Logs to database and pushes to IDS queue.
    """
    for neuron_id in range(n_neurons):
        # Get spikes for this neuron
        mask = spike_neurons == neuron_id
        neuron_spikes = spike_times[mask]
        n_spikes = len(neuron_spikes)

        # Calculate spike rate (Hz)
        spike_rate = round((n_spikes / window_ms) * 1000, 2)

        # Calculate inter-spike interval (ms)
        if n_spikes > 1:
            isi = round(float(np.mean(np.diff(neuron_spikes))), 2)
        else:
            isi = float(window_ms)  # max ISI if 0 or 1 spike

        # Spike amplitude (simulated — constant for LIF)
        spike_amplitude = round(np.random.uniform(0.7, 0.9), 3)

        # Classify firing pattern
        if spike_rate == 0:
            firing_pattern = 'silent'
        elif spike_rate > 120:
            firing_pattern = 'burst'
        else:
            firing_pattern = 'regular'

        # Build signal dict
        signal = {
            "source": "snn",
            "timestamp": datetime.now().isoformat(),
            "neuron_id": neuron_id,
            "spike_rate": spike_rate,
            "inter_spike_interval": isi,
            "spike_amplitude": spike_amplitude,
            "firing_pattern": firing_pattern,
            "network_layer": 1,
            "attack_injected": attack_mode
        }

        # Log to database
        write_spike_log(
            neuron_id=neuron_id,
            spike_rate=spike_rate,
            inter_spike_interval=isi,
            spike_amplitude=spike_amplitude,
            firing_pattern=firing_pattern,
            network_layer=1
        )

        # Push to IDS queue
        if ids_queue is not None:
            try:
                ids_queue.put_nowait(signal)
            except Exception:
                pass

    # Throttled print — only on status change or every 10 seconds
    global _last_print_time, _last_status
    total_spikes = len(spike_times)
    avg_rate = round((total_spikes / (n_neurons * window_ms)) * 1000, 2)
    status = "[NORMAL]" if not attack_mode or attack_mode == "normal" else f"[ATTACK: {attack_mode}]"
    now = time.time()
    if status != _last_status or (now - _last_print_time) >= 1:
        print(f"[SNN] {status} Spikes: {total_spikes} | "
              f"Avg Rate: {avg_rate}Hz | "
              f"Time: {datetime.now().strftime('%H:%M:%S')}")
        _last_print_time = now
        _last_status = status
