import threading
import time
import random


ATTACK_TYPES = [
    'high_frequency',
    'timing_gap',
    'slow_drift',
    'silence'
]


class AttackInjector:
    def __init__(self, simulator):
        self.simulator = simulator
        self.stop_event = threading.Event()
        self.thread = threading.Thread(
            target=self._injection_loop, daemon=True
        )

    def start(self):
        self.thread.start()
        print("[INJECTOR] Attack injector started.")

    def stop(self):
        self.stop_event.set()

    def _injection_loop(self):
        # Wait before first attack — let baseline establish
        time.sleep(15)

        while not self.stop_event.is_set():
            # Normal period — random 20-40 seconds
            normal_duration = random.randint(20, 40)
            print(f"[INJECTOR] Normal operation for "
                  f"{normal_duration}s...")
            self.stop_event.wait(normal_duration)
            if self.stop_event.is_set():
                break

            # Pick random attack
            attack = random.choice(ATTACK_TYPES)
            attack_duration = random.randint(5, 10)

            print(f"[INJECTOR] >>> INJECTING: {attack} "
                  f"for {attack_duration}s <<<")

            # Set attack on simulator
            self.simulator.attack_mode = attack

            if attack == 'high_frequency':
                self.simulator.attack_params = {'rate': 200}

            elif attack == 'timing_gap':
                # Alternates between high and zero to create gaps
                self.simulator.attack_params = {'rate': 5}

            elif attack == 'slow_drift':
                # Gradually increases rate
                for drift in range(60, 150, 10):
                    if self.stop_event.is_set():
                        break
                    self.simulator.attack_params = {
                        'drift_rate': drift
                    }
                    time.sleep(1)

            elif attack == 'silence':
                self.simulator.attack_params = {}

            # Hold attack for duration
            self.stop_event.wait(attack_duration)

            # Reset to normal
            print(f"[INJECTOR] Attack ended — returning to normal.")
            self.simulator.attack_mode = None
            self.simulator.attack_params = {}
