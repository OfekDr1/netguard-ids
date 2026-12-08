import json
import urllib.request

class TelegramAlerter:
    def __init__(self, enabled=False, bot_token="", chat_id=""):
        self.enabled = enabled
        self.bot_token = "".join(str(bot_token).split())
        self.chat_id = "".join(str(chat_id).split())

    def send_alert(self, alert, target_ip):
        if not self.enabled or not self.bot_token or not self.chat_id:
            return

        ports_preview = ", ".join(map(str, alert["ports"][:15]))
        if len(alert["ports"]) > 15:
            ports_preview += f" ... (+{len(alert['ports']) - 15} more)"

        src_ip = alert["src_ip"]
        scan_type = alert["type"]

        message = (
            f"🚨 *NetGuard IDS Alert ({alert['severity']})*\n\n"
            f"*Type:* `{scan_type}`\n"
            f"*Attacker IP:* `{src_ip}`\n"
            f"*Target NAS IP:* `{target_ip}`\n"
            f"*Activity:* {alert['port_count']} unique ports in {alert['window']}s\n"
            f"*Ports:* `{ports_preview}`\n\n"
            f"💡 *Recommended Action:* Block `{src_ip}` at host firewall (`iptables`)."
        )

        # הגבלת אורך callback_data ל-64 תווים לפי מגבלת טלגרם
        block_cb = f"block:{src_ip}:{scan_type}"[:64]
        ignore_cb = f"ignore:{src_ip}"[:64]

        reply_markup = {
            "inline_keyboard": [[
                {"text": f"🛡️ Block {src_ip}", "callback_data": block_cb},
                {"text": "✖️ Ignore", "callback_data": ignore_cb}
            ]]
        }

        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        payload = json.dumps({
            "chat_id": self.chat_id,
            "text": message,
            "parse_mode": "Markdown",
            "reply_markup": reply_markup
        }).encode("utf-8")

        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"}
        )

        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                if response.status != 200:
                    print(f"[!] Telegram alert failed with status: {response.status}")
        except Exception as e:
            print(f"[!] Failed to send Telegram alert: {e}")
