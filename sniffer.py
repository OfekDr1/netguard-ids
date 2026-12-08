import json
import subprocess
import threading
import time
from datetime import datetime
from scapy.all import sniff, IP, TCP
from detector import IntrusionDetector
from logger import AlertLogger
from alerter import TelegramAlerter
from blocker import FirewallBlocker
from tg_bot import TelegramActionListener

def load_config():
    with open("config.json", "r", encoding="utf-8") as f:
        return json.load(f)

config = load_config()
local_ips = set(subprocess.check_output(["hostname", "-I"]).decode().split())

detector = IntrusionDetector(
    fast_threshold=config["fast_threshold"],
    fast_window=config["fast_window"],
    slow_threshold=config["slow_threshold"],
    slow_window=config["slow_window"],
    stealth_threshold=config["stealth_threshold"],
    stealth_window=config["stealth_window"],
    alert_cooldown=config["alert_cooldown"]
)
logger = AlertLogger(log_file=config["log_file"])
blocker = FirewallBlocker()
tg_listener = TelegramActionListener(load_config, blocker)

def firewall_sync_loop():
    while True:
        try:
            blocker.sync_rules()
        except Exception as e:
            print(f"[!] Firewall sync error: {e}")
        time.sleep(2)

threading.Thread(target=firewall_sync_loop, daemon=True).start()
threading.Thread(target=tg_listener.poll_loop, daemon=True).start()

STEALTH_FLAG_SETS = [set(), {"F"}, {"F", "P", "U"}]

def process_packet(packet):
    if not (packet.haslayer(IP) and packet.haslayer(TCP)):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    if dst_ip not in local_ips or src_ip in local_ips:
        return

    flags_str = str(packet[TCP].flags)
    dport = packet[TCP].dport
    alert = None

    if flags_str == "S":
        alert = detector.analyze_syn(src_ip, dport)
    elif set(flags_str) in STEALTH_FLAG_SETS:
        alert = detector.analyze_stealth(src_ip, dport, flags_str)

    if alert:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print("\n" + "=" * 65)
        print(f"[ALERT - {alert['severity']}] {timestamp} | {alert['type']} DETECTED!")
        print(f"Source IP : {alert['src_ip']}")
        print(f"Target IP : {dst_ip}")
        print(f"Activity  : {alert['port_count']} unique ports scanned in {alert['window']}s")
        print(f"Ports     : {alert['ports']}")
        print("=" * 65 + "\n")

        logger.log_alert(alert, dst_ip)

        current_cfg = load_config()
        alerter = TelegramAlerter(
            enabled=current_cfg.get("telegram_enabled", False),
            bot_token=current_cfg.get("telegram_bot_token", ""),
            chat_id=current_cfg.get("telegram_chat_id", "")
        )
        alerter.send_alert(alert, dst_ip)

print(f"Protected NAS IPs: {local_ips}")
print(f"Logging alerts to: {config['log_file']} | Telegram enabled: {config.get('telegram_enabled', False)}")
print(f"NetGuard IDS/IPS active on {config['interfaces']} (Semi-Active Containment ready)...")

sniff(
    iface=config["interfaces"],
    filter="tcp",
    prn=process_packet,
    store=False
)
