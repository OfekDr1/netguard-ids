import time
from collections import defaultdict

class IntrusionDetector:
    def __init__(
        self,
        fast_threshold=10,
        fast_window=5,
        slow_threshold=20,
        slow_window=3600,
        stealth_threshold=3,
        stealth_window=60,
        alert_cooldown=60
    ):
        self.fast_threshold = fast_threshold
        self.fast_window = fast_window
        self.slow_threshold = slow_threshold
        self.slow_window = slow_window
        self.stealth_threshold = stealth_threshold
        self.stealth_window = stealth_window
        self.alert_cooldown = alert_cooldown

        # { src_ip: { dport: last_seen_timestamp } }
        self.syn_tracker = defaultdict(dict)
        # { src_ip: [ (timestamp, dport, scan_type), ... ] }
        self.stealth_tracker = defaultdict(list)
        # { (src_ip, alert_type): last_alert_timestamp }
        self.last_alert_time = {}

    def _can_alert(self, src_ip, alert_type, now):
        key = (src_ip, alert_type)
        last = self.last_alert_time.get(key, 0)
        if now - last > self.alert_cooldown:
            self.last_alert_time[key] = now
            return True
        return False

    def analyze_syn(self, src_ip, dport):
        now = time.time()
        ip_ports = self.syn_tracker[src_ip]

        # 1. ניקוי פורטים שיצאו מהחלון הארוך ביותר (שעה)
        expired = [p for p, ts in ip_ports.items() if now - ts > self.slow_window]
        for p in expired:
            del ip_ports[p]

        # 2. רישום הפורט הנוכחי
        ip_ports[dport] = now

        # 3. בדיקת חלון מהיר (סריקה אגרסיבית)
        fast_ports = sorted([p for p, ts in ip_ports.items() if now - ts <= self.fast_window])
        if len(fast_ports) >= self.fast_threshold:
            if self._can_alert(src_ip, "FAST_PORT_SCAN", now):
                ip_ports.clear()
                return {
                    "type": "FAST_PORT_SCAN",
                    "severity": "HIGH",
                    "src_ip": src_ip,
                    "port_count": len(fast_ports),
                    "ports": fast_ports,
                    "window": self.fast_window
                }

        # 4. בדיקת חלון איטי (Low-and-Slow Scan)
        if len(ip_ports) >= self.slow_threshold:
            if self._can_alert(src_ip, "SLOW_PORT_SCAN", now):
                all_ports = sorted(ip_ports.keys())
                ip_ports.clear()
                return {
                    "type": "SLOW_PORT_SCAN",
                    "severity": "MEDIUM",
                    "src_ip": src_ip,
                    "port_count": len(all_ports),
                    "ports": all_ports,
                    "window": self.slow_window
                }

        return None

    def analyze_stealth(self, src_ip, dport, flags_str):
        # זיהוי סוג הסריקה החמקנית לפי הדגלים
        if flags_str == "":
            scan_subtype = "NULL_SCAN"
        elif flags_str == "F":
            scan_subtype = "FIN_SCAN"
        elif set(flags_str) == {"F", "P", "U"}:
            scan_subtype = "XMAS_SCAN"
        else:
            return None

        now = time.time()
        events = self.stealth_tracker[src_ip]

        # שמירת אירועים רק בתוך חלון הסריקה החמקנית (60 שניות)
        events[:] = [ev for ev in events if now - ev[0] <= self.stealth_window]
        events.append((now, dport, scan_subtype))

        if len(events) >= self.stealth_threshold:
            alert_type = f"STEALTH_{scan_subtype}"
            if self._can_alert(src_ip, alert_type, now):
                ports = sorted(list({ev[1] for ev in events}))
                events.clear()
                return {
                    "type": alert_type,
                    "severity": "HIGH",
                    "src_ip": src_ip,
                    "port_count": len(ports),
                    "ports": ports,
                    "window": self.stealth_window
                }

        return None
