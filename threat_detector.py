import statistics
from datetime import datetime, timedelta, timezone
from collections import defaultdict, deque
import threading

class ThreatDetector:
    def __init__(self):
        self.failed_logins = defaultdict(list)
        self.connection_counts = defaultdict(deque)
        self.blacklisted_ips = set()
        self.port_access = defaultdict(set)
        self.lock = threading.Lock()

    def update_blacklist(self, ips):
        with self.lock:
            self.blacklisted_ips = set(ips)

    def add_blacklisted_ip(self, ip):
        with self.lock:
            self.blacklisted_ips.add(ip)

    def process_log(self, log_entry):
        with self.lock:
            source_ip = log_entry.get('source_ip', '0.0.0.0')
            event_type = log_entry.get('event_type', '')
            timestamp = log_entry.get('timestamp', datetime.now(timezone.utc))
            if isinstance(timestamp, str):
                timestamp = datetime.fromisoformat(timestamp)

            score = 0
            reasons = []

            # Rule 1: Blacklisted IP
            if source_ip in self.blacklisted_ips:
                score += 50
                reasons.append('Blacklisted IP')

            # Rule 2: Multiple failed logins (5 in 1 min)
            if event_type == 'failed_login':
                self.failed_logins[source_ip].append(timestamp)
                cut = timestamp - timedelta(minutes=1)
                self.failed_logins[source_ip] = [t for t in self.failed_logins[source_ip] if t > cut]
                fails = len(self.failed_logins[source_ip])
                if fails >= 5:
                    score += 30
                    reasons.append(f'{fails} failed logins in 1 min')

            # Rule 3: Port scanning (10 distinct ports in 60s)
            if event_type == 'connection':
                dest_port = log_entry.get('destination_port')
                if dest_port:
                    self.port_access[source_ip].add((timestamp, dest_port))
                # Clean old entries safely
                cutoff = timestamp - timedelta(seconds=60)
                expired = {(t, p) for t, p in self.port_access[source_ip] if t <= cutoff}
                self.port_access[source_ip] -= expired
                # Count distinct ports still in window
                recent_ports = {p for t, p in self.port_access[source_ip] if t > cutoff}
                if len(recent_ports) >= 10:
                    score += 40
                    reasons.append('Port scanning pattern')

            # Rule 4: Firewall block
            if event_type == 'firewall_block':
                score += 20
                reasons.append('Firewall block')

            if score == 0:
                return None

            # ML anomaly detection (adds extra if traffic spike)
            anomaly = self._check_anomaly(source_ip, timestamp, log_entry)
            if anomaly:
                score += anomaly['score_impact']
                reasons.append(anomaly['reason'])

            severity = 'low'
            if score >= 81:
                severity = 'critical'
            elif score >= 61:
                severity = 'high'
            elif score >= 31:
                severity = 'medium'

            description = '; '.join(reasons)
            return {
                'threat_type': reasons[0],
                'threat_score': score,
                'severity': severity,
                'description': description,
                'source_ip': source_ip,
                'timestamp': timestamp
            }

    def _check_anomaly(self, ip, timestamp, log_entry):
        if log_entry.get('event_type') != 'connection':
            return None
        counts = self.connection_counts[ip]
        while counts and counts[0][0] < timestamp - timedelta(minutes=5):
            counts.popleft()
        recent = sum(1 for t, c in counts if t > timestamp - timedelta(minutes=1))
        if recent == 0:
            counts.append((timestamp, 1))
            return None
        minute_counts = [c for t, c in counts]
        if len(minute_counts) < 3:
            counts.append((timestamp, recent+1))
            return None
        mean = statistics.mean(minute_counts)
        stddev = statistics.stdev(minute_counts) if len(minute_counts) > 1 else 0.1
        if recent > mean + 3 * stddev:
            counts.append((timestamp, recent))
            return {
                'score_impact': 15,
                'reason': f'Anomalous traffic ({recent} conn/min vs mean {mean:.1f})'
            }
        counts.append((timestamp, recent+1))
        return None

detector = ThreatDetector()