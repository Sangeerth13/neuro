import time
from collections import defaultdict


class AdaptiveResponse:
    def __init__(self):
        self.alert_history = defaultdict(list)
        self.cooldowns = defaultdict(lambda: 5.0)
        self.last_alert = defaultdict(float)
        self.escalation_counts = defaultdict(int)
        self.WINDOW = 60
        self.BASE_COOLDOWN = 5
        self.MIN_COOLDOWN = 2
        self.MAX_COOLDOWN = 30

    def _clean_history(self, source):
        now = time.time()
        self.alert_history[source] = [
            t for t in self.alert_history[source]
            if now - t < self.WINDOW
        ]

    def should_alert(self, source, severity):
        now = time.time()
        self._clean_history(source)
        since_last = now - self.last_alert[source]
        current_cooldown = self.cooldowns[source]
        if since_last < current_cooldown:
            return False, severity, "cooldown"
        recent_count = len(self.alert_history[source])
        adjusted_severity = severity
        reason = "normal"
        if recent_count >= 10:
            adjusted_severity = "critical"
            self.cooldowns[source] = self.MIN_COOLDOWN
            reason = f"escalated — {recent_count} alerts in {self.WINDOW}s"
            self.escalation_counts[source] += 1
        elif recent_count >= 5:
            adjusted_severity = self._escalate(severity)
            self.cooldowns[source] = 3.0
            reason = f"elevated — {recent_count} alerts in {self.WINDOW}s"
        elif recent_count >= 3:
            self.cooldowns[source] = 3.0
            reason = f"repeated — {recent_count} alerts in {self.WINDOW}s"
        else:
            self.cooldowns[source] = min(
                self.BASE_COOLDOWN,
                self.cooldowns[source] * 1.1
            )
        return True, adjusted_severity, reason

    def record_alert(self, source):
        now = time.time()
        self.alert_history[source].append(now)
        self.last_alert[source] = now

    def get_status(self, source):
        self._clean_history(source)
        return {
            'source': source,
            'cooldown': round(self.cooldowns[source], 1),
            'recent_alerts': len(self.alert_history[source]),
            'escalations': self.escalation_counts[source]
        }

    def _escalate(self, severity):
        order = ['low', 'medium', 'high', 'critical']
        try:
            idx = order.index(severity)
            return order[min(idx + 1, len(order) - 1)]
        except ValueError:
            return severity
