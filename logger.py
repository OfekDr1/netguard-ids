import json
from datetime import datetime

class AlertLogger:
    def __init__(self, log_file="alerts.jsonl"):
        self.log_file = log_file

    def log_alert(self, alert, target_ip):
        record = {
            "timestamp": datetime.now().isoformat(),
            "severity": alert["severity"],
            "type": alert["type"],
            "src_ip": alert["src_ip"],
            "target_ip": target_ip,
            "port_count": alert["port_count"],
            "window_seconds": alert["window"],
            "ports": alert["ports"]
        }
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
