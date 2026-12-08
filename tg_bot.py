import json
import time
import urllib.request

class TelegramActionListener:
    def __init__(self, config_loader, blocker):
        self.load_config = config_loader
        self.blocker = blocker
        self.offset = 0

    def _api_call(self, token, method, payload):
        url = f"https://api.telegram.org/bot{token}/{method}"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def poll_loop(self):
        while True:
            cfg = self.load_config()
            enabled = cfg.get("telegram_enabled", False)
            token = "".join(str(cfg.get("telegram_bot_token", "")).split())
            allowed_chat = "".join(str(cfg.get("telegram_chat_id", "")).split())

            if not enabled or not token or not allowed_chat:
                time.sleep(5)
                continue

            try:
                res = self._api_call(token, "getUpdates", {
                    "offset": self.offset,
                    "timeout": 20,
                    "allowed_updates": ["callback_query"]
                })

                for update in res.get("result", []):
                    self.offset = update["update_id"] + 1
                    cb = update.get("callback_query")
                    if not cb:
                        continue

                    chat_id = str(cb.get("message", {}).get("chat", {}).get("id", ""))
                    if chat_id != allowed_chat:
                        continue  # התעלמות מבקשות ממשתמשים לא מורשים

                    self._handle_callback(token, cb)

            except Exception:
                time.sleep(3)

    def _handle_callback(self, token, cb):
        cb_id = cb["id"]
        data = cb.get("data", "")
        msg = cb.get("message", {})
        chat_id = msg["chat"]["id"]
        message_id = msg["message_id"]
        orig_text = msg.get("text", "")

        parts = data.split(":", 2)
        action = parts[0] if parts else ""
        ip_str = parts[1] if len(parts) > 1 else ""
        reason = parts[2] if len(parts) > 2 else "Telegram Alert Action"

        if action == "block" and ip_str:
            ok, status_msg = self.blocker.request_block(ip_str, reason=reason, source="Telegram Bot")
            toast = f"🛡️ {status_msg}"
            footer = f"\n\n✅ Action Taken: {status_msg}" if ok else f"\n\n⚠️ Blocked Rejected: {status_msg}"
        elif action == "ignore" and ip_str:
            toast = f"Ignored alert for {ip_str}"
            footer = f"\n\n✖️ Action Taken: Alert ignored by admin."
        else:
            return

        try:
            # סגירת אנימציית הטעינה על הכפתור בטלגרם
            self._api_call(token, "answerCallbackQuery", {"callback_query_id": cb_id, "text": toast})
            # עדכון ההודעה והסרת הכפתורים כדי למנוע לחיצה כפולה
            self._api_call(token, "editMessageText", {
                "chat_id": chat_id,
                "message_id": message_id,
                "text": orig_text + footer,
                "reply_markup": {"inline_keyboard": []}
            })
        except Exception as e:
            print(f"[!] Telegram callback update error: {e}")
