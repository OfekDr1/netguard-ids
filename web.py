import json
import os
import urllib.request
import urllib.error
from collections import Counter
from datetime import datetime
from flask import Flask, render_template, jsonify, request
from blocker import FirewallBlocker

app = Flask(__name__)
blocker = FirewallBlocker()

LOG_FILE = "alerts.jsonl"
ARCHIVE_FILE = "alerts_archive.jsonl"
CONFIG_FILE = "config.json"

def load_jsonl(filepath, limit=100):
    if not os.path.exists(filepath):
        return []
    items = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return list(reversed(items[-limit:]))

def load_config():
    if not os.path.exists(CONFIG_FILE):
        return {}
    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/data")
def api_data():
    alerts = load_jsonl(LOG_FILE, limit=100)
    archived = load_jsonl(ARCHIVE_FILE, limit=200)
    high_count = sum(1 for a in alerts if a.get("severity") == "HIGH")
    src_counts = Counter(a.get("src_ip") for a in alerts if a.get("src_ip"))
    top_attacker = src_counts.most_common(1)[0] if src_counts else ("None", 0)
    cfg = load_config()
    blocked = blocker.load_blocked()

    return jsonify({
        "stats": {
            "total": len(alerts),
            "high": high_count,
            "blocked_count": len(blocked),
            "top_attacker": f"{top_attacker[0]} ({top_attacker[1]})" if top_attacker[1] else "None"
        },
        "alerts": alerts,
        "archived_alerts": archived,
        "blocked": blocked,
        "telegram": {
            "enabled": cfg.get("telegram_enabled", False),
            "bot_token": cfg.get("telegram_bot_token", ""),
            "chat_id": cfg.get("telegram_chat_id", "")
        }
    })

@app.route("/api/alerts/archive", methods=["POST"])
def archive_alerts():
    if not os.path.exists(LOG_FILE):
        return jsonify({"ok": False, "message": "No active alerts to archive"}), 400

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip()]

    if not lines:
        return jsonify({"ok": False, "message": "Active alert log is already empty"}), 400

    archived_at = datetime.now().isoformat()
    with open(ARCHIVE_FILE, "a", encoding="utf-8") as af:
        for line in lines:
            try:
                entry = json.loads(line)
                entry["archived_at"] = archived_at
                af.write(json.dumps(entry) + "\n")
            except json.JSONDecodeError:
                af.write(line + "\n")

    # ריקון הקובץ במקום (שומר על ה-inode של ה-Bind Mount ב-Docker)
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        pass

    return jsonify({"ok": True, "message": f"Archived {len(lines)} alert(s)"})

@app.route("/api/alerts/purge", methods=["POST"])
def purge_archive():
    with open(ARCHIVE_FILE, "w", encoding="utf-8") as af:
        pass
    return jsonify({"ok": True, "message": "Archived history permanently deleted"})

@app.route("/api/block", methods=["POST"])
def api_block():
    data = request.json or {}
    ip_str = str(data.get("ip", "")).strip()
    reason = str(data.get("reason", "Dashboard Manual Block")).strip()
    ok, msg = blocker.request_block(ip_str, reason=reason, source="Dashboard")
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)

@app.route("/api/unblock", methods=["POST"])
def api_unblock():
    data = request.json or {}
    ip_str = str(data.get("ip", "")).strip()
    ok, msg = blocker.request_unblock(ip_str)
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)

@app.route("/api/telegram", methods=["POST"])
def save_telegram():
    data = request.json or {}
    cfg = load_config()
    cfg["telegram_enabled"] = bool(data.get("enabled", False))
    cfg["telegram_bot_token"] = "".join(str(data.get("bot_token", "")).split())
    cfg["telegram_chat_id"] = "".join(str(data.get("chat_id", "")).split())

    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=4)

    return jsonify({"status": "saved"})

@app.route("/api/telegram/test", methods=["POST"])
def test_telegram():
    data = request.json or {}
    token = "".join(str(data.get("bot_token", "")).split())
    chat_id = "".join(str(data.get("chat_id", "")).split())

    if not token or not chat_id:
        return jsonify({"ok": False, "error": "Missing Bot Token or Chat ID"}), 400

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps({
        "chat_id": chat_id,
        "text": "✅ *NetGuard IDS*: Telegram integration is active and connected!",
        "parse_mode": "Markdown"
    }).encode("utf-8")

    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return jsonify({"ok": True})
    except urllib.error.HTTPError as e:
        return jsonify({"ok": False, "error": f"Telegram API Error ({e.code}) - Check Token/Chat ID"}), 400
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5050)
